package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

type refreshingStream struct {
	*testStream
	refresh func()
}

func (s *refreshingStream) Context() context.Context {
	s.refresh()
	return s.ctx
}

func TestManagedExchangeFencesAttributionAndReceipt(t *testing.T) {
	revision := strings.Repeat("f", 64)
	r := &registry{path: filepath.Join(t.TempDir(), "bindings.json"), node: "worker", revision: revision}
	snapshot := inventory{
		Version: 1, Node: r.node, NodeUID: "node-id", ClusterUID: "cluster-id",
		Revision: revision, Observed: time.Now().UnixNano(),
		Pods: map[string]binding{"10.0.0.8": {
			Pod: "worker", Namespace: "agents", PodUID: "pod", SandboxID: strings.Repeat("a", 64),
			Containers: map[string]string{"worker": strings.Repeat("b", 64)},
		}},
	}
	save := func() {
		raw, err := json.Marshal(snapshot)
		requireOK(t, err)
		requireOK(t, os.WriteFile(r.path+".next", raw, 0600))
		requireOK(t, os.Rename(r.path+".next", r.path))
	}
	save()
	known, err := r.lookup("10.0.0.8")
	requireOK(t, err)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if r.confirm(cancelled, "10.0.0.8", known, time.Now().UnixNano()) == nil {
		t.Fatal("a pre-request snapshot authorised a new exchange")
	}
	header := requestHeaders()
	attributes, err := structpb.NewStruct(map[string]any{
		"source.address": "10.0.0.8:1234", "connection.requested_server_name": "api.example.test",
		"connection.tls_version": "TLSv1.3",
	})
	requireOK(t, err)
	header.Attributes = map[string]*structpb.Struct{"envoy.filters.http.ext_proc": attributes}
	stream := &testStream{ctx: t.Context(), requests: []*extproc.ProcessingRequest{header}}
	called := false
	g := gate{registry: r, slots: make(chan struct{}, 1), commit: func(_ context.Context, f frame) error {
		called = true
		if f.Source.PodUID != "pod" || f.Source.ClusterUID != "cluster-id" || f.Source.Containers["worker"] != strings.Repeat("b", 64) {
			t.Fatal("failed to bind the request to CRI identity")
		}
		changed := snapshot.Pods["10.0.0.8"]
		changed.SandboxID = strings.Repeat("c", 64)
		snapshot.Pods["10.0.0.8"] = changed
		save()
		return nil
	}}
	fresh := &refreshingStream{stream, sync.OnceFunc(func() {
		snapshot.Observed = time.Now().UnixNano()
		save()
	})}
	if status.Code(g.Process(fresh)) != codes.FailedPrecondition || !called || len(stream.replies) != 0 {
		t.Fatal("a receipt for an old sandbox released a replacement")
	}
	snapshot.Observed = time.Now().Add(-time.Minute).UnixNano()
	save()
	if _, err := r.lookup("10.0.0.8"); err == nil {
		t.Fatal("stale bindings were accepted")
	}
	snapshot.Observed = time.Now().UnixNano()
	snapshot.Revision = strings.Repeat("d", 64)
	save()
	if _, err := r.lookup("10.0.0.8"); err == nil {
		t.Fatal("accepted another gate revision")
	}
}

func TestConnectionBindingRequiresEnvoyAttributesAndMatchingSNI(t *testing.T) {
	req := requestHeaders()
	f := frame{Headers: map[string]string{":scheme": "https", ":authority": "api.example.test:443"}}
	if _, err := downstream(req); err == nil {
		t.Fatal("application headers were trusted as connection identity")
	}
	values, err := structpb.NewStruct(map[string]any{
		"source.address": "10.0.0.2", "connection.requested_server_name": "other.example.test", "connection.tls_version": "TLSv1.3",
	})
	requireOK(t, err)
	req.Attributes = map[string]*structpb.Struct{"envoy.filters.http.ext_proc": values}
	if err := f.connection(req); err == nil {
		t.Fatal("mismatched authority was accepted")
	}
	delete(values.Fields, "connection.requested_server_name")
	delete(values.Fields, "connection.tls_version")
	f.Headers[":scheme"] = "http"
	f.Headers[":authority"] = "api.example.test"
	requireOK(t, f.connection(req))
	if address, err := downstream(req); err != nil || address != "10.0.0.2" {
		t.Fatalf("valid plaintext connection rejected: %v", err)
	}
}
