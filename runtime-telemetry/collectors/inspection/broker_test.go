package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/status"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testTLS(t *testing.T, dir string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireOK(t, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"api.example.test", "localhost"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	requireOK(t, err)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	requireOK(t, err)
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	requireOK(t, os.WriteFile(filepath.Join(dir, "ca.crt"), public, 0600))
	requireOK(t, os.WriteFile(filepath.Join(dir, "tls.crt"), public, 0600))
	requireOK(t, os.WriteFile(filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(public)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

type fixture struct {
	cluster *kfake.Cluster
	client  *kgo.Client
	cfg     configuration
	dir     string
}

func testBroker(t *testing.T, replicas int16, minimum string) fixture {
	return testTopic(t, replicas, minimum, topic)
}

func testTopic(t *testing.T, replicas int16, minimum, name string) fixture {
	t.Helper()
	dir := t.TempDir()
	requireOK(t, os.Chmod(dir, 0700))
	cert, pool := testTLS(t, dir)
	cluster := kfake.MustCluster(kfake.NumBrokers(3), kfake.ClusterID("signals"),
		kfake.ListenFn(func(_, _ string) (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }),
		kfake.TLS(&tls.Config{
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		}))
	t.Cleanup(cluster.Close)
	client, err := brokerClient(dir, cluster.ListenAddrs())
	requireOK(t, err)
	t.Cleanup(client.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	created, err := kadm.NewClient(client).CreateTopic(ctx, 3, replicas, map[string]*string{
		"min.insync.replicas": &minimum, "unclean.leader.election.enable": kmsg.StringPtr("false"),
		"cleanup.policy": kmsg.StringPtr("delete"), "retention.ms": kmsg.StringPtr("3600000"),
		"retention.bytes": kmsg.StringPtr("67108864"),
	}, name)
	requireOK(t, err)
	cfg := configuration{
		SchemaVersion: 1, Brokers: cluster.ListenAddrs(), KafkaClusterID: "signals",
		TopicID: base64.RawURLEncoding.EncodeToString(created.ID[:]),
		Source: binding{
			ClusterUID: "workload", NodeUID: "node", Namespace: "sandbox", PodUID: "pod",
			SandboxID: strings.Repeat("a", 64), PolicyRevision: strings.Repeat("b", 64),
		},
	}
	raw, err := json.Marshal(cfg)
	requireOK(t, err)
	requireOK(t, os.WriteFile(filepath.Join(dir, "binding.json"), raw, 0600))
	return fixture{cluster, client, cfg, dir}
}

func (b fixture) start(t *testing.T) string {
	t.Helper()
	sockets := t.TempDir()
	requireOK(t, os.Chmod(sockets, 0700))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- run(ctx, b.dir, sockets)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			requireOK(t, err)
		case <-time.After(5 * time.Second):
			t.Error("gate did not shut down")
		}
	})
	path := filepath.Join(sockets, "inspection.sock")
	deadline := time.After(10 * time.Second)
	for {
		select {
		case err := <-done:
			t.Fatalf("gate exited before listening: %v", err)
		case <-deadline:
			t.Fatal("gate did not start")
		case <-time.After(10 * time.Millisecond):
			if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0600 {
				return path
			}
		}
	}
}

func TestGateToKafka(t *testing.T) {
	b := testBroker(t, 3, "2")
	conn, err := grpc.NewClient("unix://"+b.start(t), grpc.WithTransportCredentials(local.NewCredentials()))
	requireOK(t, err)
	defer conn.Close()
	client := extproc.NewExternalProcessorClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream, err := client.Process(ctx)
	requireOK(t, err)
	first := requestHeaders()
	first.GetRequestHeaders().EndOfStream = true
	last := &extproc.ProcessingRequest{Request: &extproc.ProcessingRequest_ResponseHeaders{ResponseHeaders: &extproc.HttpHeaders{
		Headers:     &core.HeaderMap{Headers: []*core.HeaderValue{{Key: ":status", RawValue: []byte("204")}}},
		EndOfStream: true,
	}}}
	for _, request := range []*extproc.ProcessingRequest{first, last} {
		requireOK(t, stream.Send(request))
		_, err := stream.Recv()
		requireOK(t, err)
	}
	requireOK(t, stream.CloseSend())
	if _, err := stream.Recv(); err != io.EOF {
		t.Fatalf("complete exchange failed: %v", err)
	}

	// No subscriber existed when the gate granted both frames.
	b.client.AddConsumeTopics(topic)
	var frames []frame
	for len(frames) < 2 {
		fetch := b.client.PollRecords(ctx, 2)
		requireOK(t, fetch.Err())
		for _, r := range fetch.Records() {
			var f frame
			requireOK(t, json.Unmarshal(r.Value, &f))
			if !f.Source.same(b.cfg.Source) || string(r.Key) != f.ExchangeID || f.Sequence != uint64(len(frames)+1) {
				t.Fatal("invalid replay key, binding or ordering")
			}
			frames = append(frames, f)
		}
	}
	if frames[0].Phase != "request_headers" || frames[1].Phase != "response_headers" || frames[0].ExchangeID != frames[1].ExchangeID {
		t.Fatal("late reader could not correlate both directions")
	}

	b.cluster.ControlKey(int16(kmsg.Produce), func(req kmsg.Request) (kmsg.Response, error, bool) {
		if req.(*kmsg.ProduceRequest).Acks != -1 {
			t.Error("producer did not require acknowledgements from all in-sync replicas")
		}
		b.cluster.KeepControl()
		return nil, nil, true // No Produce response, even if the client retries.
	})
	stalled, err := client.Process(ctx)
	requireOK(t, err)
	requireOK(t, stalled.Send(first))
	if reply, err := stalled.Recv(); reply != nil || (status.Code(err) != codes.DeadlineExceeded && status.Code(err) != codes.Unavailable) || ctx.Err() != nil {
		t.Fatalf("unacknowledged publish was not refused within the gate deadline: %v", err)
	}
}

func TestRefuseWrongOrUnsafeSignalTopic(t *testing.T) {
	b := testBroker(t, 3, "2")
	cfg := b.cfg
	cfg.KafkaClusterID = "another"
	if checkBroker(t.Context(), b.client, cfg) == nil {
		t.Fatal("accepted a different broker cluster")
	}
	cfg = b.cfg
	cfg.TopicID = "replacement"
	if checkBroker(t.Context(), b.client, cfg) == nil {
		t.Fatal("accepted a replacement topic")
	}
	for _, bad := range []fixture{testBroker(t, 3, "1"), testBroker(t, 1, "2")} {
		if checkBroker(t.Context(), bad.client, bad.cfg) == nil {
			t.Fatal("accepted a single-replica durability policy")
		}
	}
}

func TestRefuseSharedOrOverlappingMounts(t *testing.T) {
	dir := t.TempDir()
	requireOK(t, os.Chmod(dir, 0755))
	if _, err := privateDirectory(dir); err == nil {
		t.Fatal("accepted a shared directory")
	}
	requireOK(t, os.Chmod(dir, 0700))
	if err := run(t.Context(), dir, dir); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatal("did not reject credential and socket directory overlap")
	}
}
