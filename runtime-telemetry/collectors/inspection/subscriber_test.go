package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
)

var readerPython = flag.String("reader-python", "", "Telemetry Python with the signals group installed")

func startReader(t *testing.T, b fixture, name string, filters ...string) *json.Decoder {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	profile, err := json.Marshal(map[string]any{
		"schema_version": 1, "cluster_uid": b.cfg.Source.ClusterUID, "brokers": b.cfg.Brokers,
		"kafka_cluster_id": b.cfg.KafkaClusterID, "topics": map[string]string{name: b.cfg.TopicID},
	})
	requireOK(t, err)
	requireOK(t, os.WriteFile(b.dir+"/reader.json", profile, 0600))
	args := []string{"-m", "straightjacket_telemetry.subscriber", "--acknowledge-sensitive", "--raw", "--reader-dir", b.dir}
	cmd := exec.CommandContext(ctx, *readerPython, append(args, filters...)...)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 3 * time.Second
	stdout, err := cmd.StdoutPipe()
	requireOK(t, err)
	stderr, err := cmd.StderrPipe()
	requireOK(t, err)
	requireOK(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		if err := cmd.Wait(); err != nil && err != context.Canceled {
			t.Errorf("subscriber: %v", err)
		}
	})
	lines := bufio.NewReader(stderr)
	for {
		line, err := lines.ReadString('\n')
		if strings.Contains(line, "Direct Kafka subscriber started") {
			break
		}
		t.Log(strings.TrimSpace(line))
		requireOK(t, err)
	}
	go io.Copy(os.Stderr, lines)
	return json.NewDecoder(stdout)
}

func TestFilteredKafkaSignals(t *testing.T) {
	if *readerPython == "" {
		t.Skip("pass -reader-python for the independent exporter and scoped subscription")
	}
	b := testTopic(t, 3, "2", "sj.signals.v1")
	reader := startReader(t, b, "sj.signals.v1", "--workload", "team/worker", "--container", "agent")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	program := `
import asyncio, sys
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from straightjacket_telemetry.signal_broker import Writer, observation
async def run():
    args = SimpleNamespace(brokers=sys.argv[1], kafka_cluster_id="signals", topic_id=sys.argv[2], tls_dir=Path(sys.argv[3]))
    with closing(Writer(args)) as w:
        w.verify()
        for i, name in enumerate(("helper", "agent")):
            target = dict(namespace="team", pod="worker", pod_uid="original", scope="container", container=name, container_id=str(i)*64)
            await w.send(observation("workload","application",dict(stream_id="logs",sequence=str(i+1)),dict(line=name),[target]))
asyncio.run(run())
`
	output, err := exec.CommandContext(ctx, *readerPython, "-c", program, strings.Join(b.cfg.Brokers, ","), b.cfg.TopicID, b.dir).CombinedOutput()
	if err != nil {
		t.Fatalf("signal publisher: %v %s", err, output)
	}
	var record struct {
		Signal string `json:"signal"`
		Offset string `json:"offset"`
		Frame  struct {
			Event map[string]string `json:"event"`
		} `json:"frame"`
	}
	requireOK(t, reader.Decode(&record))
	if record.Signal != "application" || record.Offset != "1" || record.Frame.Event["line"] != "agent" {
		t.Fatal("container reader did not receive exactly its own signal position")
	}
}

type brokerEvent struct {
	Frame     frame  `json:"frame"`
	Partition int32  `json:"partition"`
	Mode      string `json:"mode"`
	Offset    string `json:"offset"`
}

func TestIndependentSubscribersEachReceiveTheSameKafkaRecord(t *testing.T) {
	if *readerPython == "" {
		t.Skip("pass -reader-python to exercise distributed consumers")
	}
	b := testBroker(t, 3, "2")
	first, second := startReader(t, b, topic), startReader(t, b, topic)
	f := frame{SchemaVersion: 1, Source: b.cfg.Source, ExchangeID: "test-exchange", Sequence: 3,
		ObservedNS: time.Now().UnixNano(), Phase: "response_body", Body: []byte("synthetic response"), EndStream: true}
	ctx, cancel := context.WithTimeout(t.Context(), ackTimeout)
	defer cancel()
	requireOK(t, publish(ctx, b.client, f))
	for _, reader := range []*json.Decoder{first, second} {
		var event brokerEvent
		requireOK(t, reader.Decode(&event))
		if !event.Frame.Source.same(f.Source) || event.Frame.ExchangeID != f.ExchangeID || event.Frame.Sequence != f.Sequence ||
			string(event.Frame.Body) != string(f.Body) || event.Offset != "0" || event.Mode != "live" {
			t.Fatal("independent reader lost the committed payload or position")
		}
	}
}

func TestNamedGroupsEachCheckpointTheirOwnCopy(t *testing.T) {
	if *readerPython == "" {
		t.Skip("pass -reader-python to exercise durable consumers")
	}
	b := testBroker(t, 3, "2")
	ctx, cancel := context.WithTimeout(t.Context(), 22*time.Second)
	defer cancel()
	f := frame{SchemaVersion: 1, Source: b.cfg.Source, ExchangeID: "retained-exchange", Sequence: 1, Phase: "request_headers"}
	requireOK(t, publish(ctx, b.client, f))
	for _, group := range []string{"audit", "accounting"} {
		reader := startReader(t, b, topic, "--group", group)
		var event brokerEvent
		requireOK(t, reader.Decode(&event))
		if event.Mode != "replay" || event.Frame.ExchangeID != f.ExchangeID {
			t.Fatal("new group did not get its own retained observation")
		}
		for {
			offsets, err := kadm.NewClient(b.client).FetchOffsets(ctx, group)
			requireOK(t, err)
			if offset, ok := offsets.Lookup(topic, event.Partition); ok && offset.Err == nil && offset.At == 1 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
}
