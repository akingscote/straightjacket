package process

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("SJ_PROCESS_TEST") != "1" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	switch mode {
	case "output":
		fmt.Print(strings.Repeat("x", 5<<20))
	case "diagnostic":
		fmt.Fprintln(os.Stderr, "token=private-test-value")
		os.Exit(1)
	case "signal", "cleanup-failure":
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGTERM)
		fmt.Print("ready\n")
		<-signals
		fmt.Print("released\n")
		if mode == "cleanup-failure" {
			fmt.Fprintln(os.Stderr, "cleanup refused")
			os.Exit(1)
		}
	default:
		os.Exit(2)
	}

	os.Exit(0)
}

func TestCancellationDoesNotHideAdapterCleanupFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &readyWriter{ready: make(chan struct{})}
	var errorsOut bytes.Buffer
	done := make(chan error, 1)
	args := helper(t, "cleanup-failure")
	go func() { done <- (Exec{}).Stream(ctx, args, out, &errorsOut) }()
	select {
	case <-out.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("helper did not start")
	}
	cancel()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "cleanup refused") {
		t.Fatal(err)
	}
}

func helper(t *testing.T, mode string) []string {
	t.Helper()
	t.Setenv("SJ_PROCESS_TEST", "1")
	return []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", mode}
}

func TestCaptureIsBoundedAndRedactsDiagnostics(t *testing.T) {
	_, err := (Exec{}).Capture(context.Background(), helper(t, "output"), nil)
	if err == nil || !strings.Contains(err.Error(), "4 MiB") {
		t.Fatal(err)
	}
	_, err = (Exec{}).Capture(context.Background(), helper(t, "diagnostic"), nil)
	if err == nil || strings.Contains(err.Error(), "private-test-value") || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatal(err)
	}
}

type readyWriter struct {
	buffer   bytes.Buffer
	ready    chan struct{}
	notified bool
}

func (w *readyWriter) Write(data []byte) (int, error) {
	n, err := w.buffer.Write(data)
	if !w.notified && strings.Contains(w.buffer.String(), "ready") {
		w.notified = true
		close(w.ready)
	}
	return n, err
}

func TestCancellationAllowsAdapterCleanupAndReapsChild(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &readyWriter{ready: make(chan struct{})}
	var errorsOut bytes.Buffer
	done := make(chan error, 1)
	args := helper(t, "signal")
	go func() { done <- (Exec{}).Stream(ctx, args, out, &errorsOut) }()
	select {
	case <-out.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("helper did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if !strings.Contains(out.buffer.String(), "released") {
			t.Fatal("graceful cleanup was skipped")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("child was not reaped")
	}
}
