// Observational collection and exclusive Pod ownership regressions.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestVerifiedTLSBodiesThroughUnixCollector(t *testing.T) {
	body := bytes.Repeat([]byte("observed\x00payload"), 8192)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	}))
	defer origin.Close()
	httpClient := origin.Client()
	httpClient.Timeout = 5 * time.Second
	response, err := httpClient.Post(origin.URL, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	received, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(received, body) {
		t.Fatal("verified TLS round-trip changed the payload:", err)
	}

	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "observer.sock"))
	if err != nil {
		t.Fatal(err)
	}
	c := &collector{queue: make(chan map[string]any, 256), slots: make(chan struct{}, 8)}
	server := grpc.NewServer()
	extproc.RegisterExternalProcessorServer(server, c)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() {
		server.Stop()
		if err := <-done; err != nil && err != grpc.ErrServerStopped {
			t.Error(err)
		}
	}()
	connection, err := grpc.NewClient(
		"unix://"+listener.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := extproc.NewExternalProcessorClient(connection).Process(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []*extproc.ProcessingRequest{
		{ObservabilityMode: true, Request: &extproc.ProcessingRequest_RequestBody{
			RequestBody: &extproc.HttpBody{Body: body, EndOfStream: true},
		}},
		{ObservabilityMode: true, Request: &extproc.ProcessingRequest_ResponseBody{
			ResponseBody: &extproc.HttpBody{Body: received, EndOfStream: true},
		}},
	} {
		if err := stream.Send(request); err != nil {
			t.Fatal(err)
		}
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if response, err := stream.Recv(); err != io.EOF || response != nil {
		t.Fatalf("observational stream returned a processing decision: %v, %v", response, err)
	}
	messages := map[uint64][]byte{}
	ended := false
	for len(c.queue) > 0 {
		value := <-c.queue
		if value["kind"] == "trace-end" {
			ended = true
		}
		if value["kind"] == "record-chunk" {
			chunk, err := base64.StdEncoding.DecodeString(value["data"].(string))
			if err != nil {
				t.Fatal(err)
			}
			id := value["message"].(uint64)
			messages[id] = append(messages[id], chunk...)
		}
	}
	for id, phase := range map[uint64]string{1: "request_body", 2: "response_body"} {
		var decoded map[string]json.RawMessage
		if err := json.Unmarshal(messages[id], &decoded); err != nil {
			t.Fatal(err)
		}
		var observed struct {
			Body []byte `json:"body"`
		}
		if err := json.Unmarshal(decoded[phase], &observed); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(observed.Body, body) {
			t.Fatalf("%s bytes changed after TLS and collector transport", phase)
		}
	}
	if !ended || c.drops.Load() != 0 {
		t.Fatal("collector omitted completion or reported drops")
	}
}

func TestDifferentPodsShareNodeButSamePodRemainsExclusive(t *testing.T) {
	directory := t.TempDir()
	first, err := acquirePodLock(directory, "pod-a")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := acquirePodLock(directory, "pod-b")
	if err != nil {
		t.Fatal("different Pods on one node must be supported:", err)
	}
	defer second.Close()
	if duplicate, err := acquirePodLock(directory, "pod-a"); err == nil {
		duplicate.Close()
		t.Fatal("same-Pod capture was not exclusive")
	}
	if _, err := acquirePodLock(directory, "../foreign"); err == nil {
		t.Fatal("unsafe Pod UID was accepted")
	}
	if err := os.Symlink(filepath.Join(directory, "target"), filepath.Join(directory, "straightjacket-http-observer-pod-c.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := acquirePodLock(directory, "pod-c"); err == nil {
		t.Fatal("symlink lock was accepted")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := acquirePodLock(directory, "pod-a")
	if err != nil {
		t.Fatal("released Pod lock could not be reacquired:", err)
	}
	replacement.Close()
}

type fixtureStream struct {
	request *extproc.ProcessingRequest
	sends   int
}

func (s *fixtureStream) Recv() (*extproc.ProcessingRequest, error) {
	if s.request == nil {
		return nil, io.EOF
	}
	value := s.request
	s.request = nil
	return value, nil
}
func (s *fixtureStream) Send(*extproc.ProcessingResponse) error { s.sends++; return nil }
func (s *fixtureStream) SetHeader(metadata.MD) error            { return nil }
func (s *fixtureStream) SendHeader(metadata.MD) error           { return nil }
func (s *fixtureStream) SetTrailer(metadata.MD)                 {}
func (s *fixtureStream) Context() context.Context               { return context.Background() }
func (s *fixtureStream) SendMsg(any) error                      { s.sends++; return nil }
func (s *fixtureStream) RecvMsg(any) error                      { return nil }

func TestLargeBodyIsChunkedWithoutContentChangesOrProcessingResponses(t *testing.T) {
	body := bytes.Repeat([]byte("full-payload"), 32768)
	stream := &fixtureStream{request: &extproc.ProcessingRequest{
		ObservabilityMode: true,
		Request: &extproc.ProcessingRequest_RequestBody{RequestBody: &extproc.HttpBody{
			Body: body, EndOfStream: true,
		}},
	}}
	c := &collector{queue: make(chan map[string]any, 256), slots: make(chan struct{}, 8)}
	if err := c.Process(stream); err != nil {
		t.Fatal(err)
	}
	var encoded []byte
	for len(c.queue) > 0 {
		value := <-c.queue
		if value["kind"] == "record-chunk" {
			part, err := base64.StdEncoding.DecodeString(value["data"].(string))
			if err != nil || len(part) > 16384 {
				t.Fatal("invalid transport chunk")
			}
			encoded = append(encoded, part...)
		}
	}
	var observed struct {
		RequestBody struct {
			Body []byte `json:"body"`
		} `json:"request_body"`
	}
	if err := json.Unmarshal(encoded, &observed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(observed.RequestBody.Body, body) || stream.sends != 0 {
		t.Fatal("collector changed data or sent a processing decision")
	}
}

func TestNonObservationAndQueuePressureFailRecordingExplicitly(t *testing.T) {
	c := &collector{queue: make(chan map[string]any, 1), slots: make(chan struct{}, 1)}
	stream := &fixtureStream{request: &extproc.ProcessingRequest{}}
	if status.Code(c.Process(stream)) != codes.FailedPrecondition {
		t.Fatal("non-observational processing was accepted")
	}

	stream.request = &extproc.ProcessingRequest{
		ObservabilityMode: true,
		Request: &extproc.ProcessingRequest_RequestBody{RequestBody: &extproc.HttpBody{
			Body: bytes.Repeat([]byte("x"), 65536),
		}},
	}
	if status.Code(c.Process(stream)) != codes.ResourceExhausted || c.drops.Load() == 0 || stream.sends != 0 {
		t.Fatal("pressure was not visible or changed traffic")
	}
}

func TestExpiryAlwaysPublishesFinalLossAndLeaseEnd(t *testing.T) {
	for _, pending := range []bool{false, true} {
		c := &collector{queue: make(chan map[string]any, 1)}
		c.drops.Store(11)
		if pending {
			c.send(map[string]any{"kind": "trace-end", "trace": 1})
		}
		var buffer bytes.Buffer
		if err := c.finish(json.NewEncoder(&buffer), "expired"); err != nil {
			t.Fatal(err)
		}
		var records []map[string]any
		decoder := json.NewDecoder(&buffer)
		for decoder.More() {
			var value map[string]any
			if err := decoder.Decode(&value); err != nil {
				t.Fatal(err)
			}
			records = append(records, value)
		}
		if records[len(records)-2]["dropped"] != float64(11) || records[len(records)-1]["reason"] != "expired" {
			t.Fatal("final loss or expiry was missing", records)
		}
		expected := 2
		if pending {
			expected++
		}
		if len(records) != expected {
			t.Fatal("control records duplicated", records)
		}
	}
}
