package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kmsg"
)

var envoy = flag.String("envoy", "", "Path to a reviewed upstream Envoy binary for the private proxy test")

func TestEnvoyInspection(t *testing.T) {
	if *envoy == "" {
		t.Skip("pass -envoy /absolute/path/to/envoy to exercise the HTTP and HTTPS listeners")
	}
	b := testBroker(t, 3, "2")
	dir := filepath.Dir(b.start(t))
	_, roots := testTLS(t, dir)
	var calls atomic.Int32
	nextSegment := make(chan struct{})
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		payload, err := io.ReadAll(r.Body)
		if err != nil || string(payload) != "question" || r.TLS == nil {
			t.Error("request body or upstream TLS lost")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		if call == 3 {
			select {
			case <-nextSegment:
			case <-r.Context().Done():
				return
			}
		}
		io.WriteString(w, "data: two\n\n")
	}))
	defer origin.Close()
	trust := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw})
	requireOK(t, os.WriteFile(filepath.Join(dir, "origin.crt"), trust, 0600))
	template, err := os.ReadFile("testdata/envoy.yaml")
	requireOK(t, err)
	port := origin.Listener.Addr().(*net.TCPAddr).Port
	config := strings.NewReplacer("SOCKET_DIR", dir, "ORIGIN_PORT", strconv.Itoa(port)).Replace(string(template))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, *envoy, "--disable-hot-restart", "--concurrency", "1", "--log-level", "error", "--config-yaml", config)
	cmd.Stderr = os.Stderr
	requireOK(t, cmd.Start())
	defer func() {
		cancel()
		if err := cmd.Wait(); err != nil && cmd.ProcessState.ExitCode() != -1 {
			t.Errorf("Envoy exited unexpectedly: %v", err)
		}
	}()
	send := func(scheme string) *http.Response {
		t.Helper()
		socket := filepath.Join(dir, scheme+".sock")
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				for {
					conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
					if err == nil || !errors.Is(err, os.ErrNotExist) {
						return conn, err
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(20 * time.Millisecond):
					}
				}
			},
		}
		t.Cleanup(transport.CloseIdleConnections)
		client := http.Client{Transport: transport, Timeout: 6 * time.Second}
		response, err := client.Post(scheme+"://api.example.test/", "text/plain", strings.NewReader("question"))
		requireOK(t, err)
		return response
	}
	post := func(scheme string) (int, string) {
		t.Helper()
		response := send(scheme)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		requireOK(t, err)
		return response.StatusCode, string(body)
	}
	const expected = "data: one\n\ndata: two\n\n"
	var reader *json.Decoder
	if *readerPython != "" {
		reader = startReader(t, b, topic)
	}
	for _, scheme := range []string{"http", "https"} {
		if code, body := post(scheme); code != 200 || body != expected {
			t.Fatalf("unexpected %s result: %d %q", scheme, code, body)
		}
		if reader != nil {
			var body string
			for {
				var event brokerEvent
				requireOK(t, reader.Decode(&event))
				f := event.Frame
				if event.Mode != "live" || f.Scheme != scheme || !f.Source.same(b.cfg.Source) ||
					(f.Phase == "request_headers" && f.Headers[":scheme"] != scheme) {
					t.Fatal("lost or misattributed live observation")
				}
				if scheme == "https" && f.Phase == "request_headers" && (f.ServerName != "api.example.test" || f.TLSVersion == "") {
					t.Fatal("missing Envoy TLS metadata")
				}
				body += string(f.Body)
				if f.EndStream && strings.HasPrefix(f.Phase, "response_") {
					break
				}
			}
			if body != "question"+expected {
				t.Fatal("direct subscriber received an incomplete exchange")
			}
		}
	}
	b.client.AddConsumeTopics(topic)
	bodies := make(map[string]string)
	var completed int
	for completed < 2 {
		fetch := b.client.PollRecords(ctx, 20)
		requireOK(t, fetch.Err())
		for _, r := range fetch.Records() {
			var f frame
			requireOK(t, json.Unmarshal(r.Value, &f))
			bodies[f.ExchangeID] += string(f.Body)
			if f.EndStream && strings.HasPrefix(f.Phase, "response_") {
				if bodies[f.ExchangeID] != "question"+expected {
					t.Fatal("broker did not preserve both directions")
				}
				completed++
			}
		}
	}
	// Fail mid-response, after the first SSE event was actually received by the client.
	response := send("https")
	defer response.Body.Close()
	first := make([]byte, len("data: one\n\n"))
	_, err = io.ReadFull(response.Body, first)
	requireOK(t, err)
	if string(first) != "data: one\n\n" {
		t.Fatal("first confirmed response segment did not reach the client")
	}
	b.cluster.ControlKey(int16(kmsg.Produce), func(kmsg.Request) (kmsg.Response, error, bool) {
		b.cluster.KeepControl()
		return nil, nil, true
	})
	close(nextSegment)
	if remaining, err := io.ReadAll(response.Body); len(remaining) != 0 || err == nil {
		t.Fatalf("unconfirmed response was not reset: %d bytes, %v", len(remaining), err)
	}
	if code, _ := post("https"); code < 500 || calls.Load() != 3 {
		t.Fatalf("request forwarded without a broker receipt: status %d, origin calls %d", code, calls.Load())
	}
}
