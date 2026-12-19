package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

const topic = "sj.http.v1"

func brokerClient(directory string, brokers []string) (*kgo.Client, error) {
	ca, err := os.ReadFile(filepath.Join(directory, "ca.crt"))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid signal broker CA")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(directory, "tls.crt"), filepath.Join(directory, "tls.key"))
	if err != nil {
		return nil, err
	}
	return kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.DialTLSConfig(&tls.Config{
			RootCAs: roots, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		}),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.MaxBufferedRecords(maxStreams),
		kgo.MaxBufferedBytes(16<<20),
		kgo.ProducerBatchMaxBytes(512<<10),
		kgo.ProduceRequestTimeout(time.Second),
		kgo.RecordDeliveryTimeout(ackTimeout),
	)
}

// acks=all alone can succeed with a single replica. Never create or reconfigure a topic here.
func checkBroker(ctx context.Context, client *kgo.Client, cfg configuration) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admin := kadm.NewClient(client)
	metadata, err := admin.Metadata(ctx, topic)
	if err != nil {
		return errors.New("signal broker metadata unavailable")
	}
	detail := metadata.Topics[topic]
	if metadata.Cluster != cfg.KafkaClusterID || detail.Err != nil || detail.ID == (kadm.TopicID{}) ||
		base64.RawURLEncoding.EncodeToString(detail.ID[:]) != cfg.TopicID || len(detail.Partitions) == 0 {
		return errors.New("signal broker cluster or topic identity mismatch")
	}
	configs, err := admin.DescribeTopicConfigs(ctx, topic)
	if err != nil || len(configs) != 1 || configs[0].Name != topic || configs[0].Err != nil {
		return errors.New("cannot verify signal topic configuration")
	}
	values := make(map[string]string)
	for _, c := range configs[0].Configs {
		values[c.Key] = c.MaybeValue()
	}
	minISR, err := strconv.Atoi(values["min.insync.replicas"])
	if err != nil || minISR < 2 || values["cleanup.policy"] != "delete" ||
		values["unclean.leader.election.enable"] != "false" {
		return errors.New("unsafe signal topic replication or cleanup policy")
	}
	for _, key := range []string{"retention.ms", "retention.bytes"} {
		if limit, err := strconv.ParseInt(values[key], 10, 64); err != nil || limit <= 0 {
			return errors.New("signal topic requires explicit time and byte retention limits")
		}
	}
	for _, p := range detail.Partitions {
		if p.Err != nil || p.Leader < 0 || len(p.Replicas) < 3 || len(p.ISR) < minISR {
			return errors.New("signal topic has insufficient replicas or no leader")
		}
	}
	return nil
}

func publish(ctx context.Context, client *kgo.Client, f frame) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	record := &kgo.Record{Topic: topic, Key: []byte(f.ExchangeID), Value: data}
	// A late broker receipt can outlive the RPC. It must not unblock another frame.
	receipt := make(chan error, 1)
	client.TryProduce(ctx, record, func(delivered *kgo.Record, err error) {
		if err == nil && (delivered != record || delivered.Partition < 0 || delivered.Offset < 0) {
			err = errors.New("invalid signal broker receipt")
		}
		receipt <- err
	})
	select {
	case err := <-receipt:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
