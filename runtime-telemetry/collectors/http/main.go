// The independent collector observes Envoy ext_proc; it never sends processing responses.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

type collector struct {
	extproc.UnimplementedExternalProcessorServer
	queue  chan map[string]any
	traces atomic.Uint64
	drops  atomic.Uint64
	slots  chan struct{}
}

func acquirePodLock(directory, uid string) (*os.File, error) {
	if !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,99}$`).MatchString(uid) {
		return nil, fmt.Errorf("invalid Pod UID")
	}
	path := filepath.Join(directory, "straightjacket-http-observer-"+uid+".lock")
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() {
		lock.Close()
		return nil, fmt.Errorf("Pod capture lock is not a regular file")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("another body capture is active for this Pod")
	}
	// Keep the inode after close: unlinking allows a concurrent opener to bypass flock.
	return lock, nil
}

func (c *collector) send(value map[string]any) bool {
	select {
	case c.queue <- value:
		return true
	default:
		c.drops.Add(1)
		return false
	}
}

func (c *collector) finish(output *json.Encoder, reason string) error {
	for len(c.queue) > 0 {
		if err := output.Encode(<-c.queue); err != nil {
			return err
		}
	}
	if err := output.Encode(map[string]any{
		"kind": "health", "traces": c.traces.Load(), "dropped": c.drops.Load(),
	}); err != nil {
		return err
	}
	return output.Encode(map[string]any{"kind": "lease-end", "reason": reason})
}

func (c *collector) Process(stream extproc.ExternalProcessor_ProcessServer) error {
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		c.drops.Add(1)
		return status.Error(codes.ResourceExhausted, "Capture concurrency exceeded")
	}
	trace := c.traces.Add(1)
	var sequence uint64
	for {
		request, err := stream.Recv()
		if err == io.EOF {
			c.send(map[string]any{"kind": "trace-end", "trace": trace, "messages": sequence})
			return nil
		}
		if err != nil {
			c.send(map[string]any{"kind": "trace-error", "trace": trace, "messages": sequence})
			return err
		}
		if !request.GetObservabilityMode() {
			c.drops.Add(1)
			return status.Error(codes.FailedPrecondition, "Only observational streams are supported")
		}
		encoded, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(request)
		if err != nil {
			c.drops.Add(1)
			return status.Error(codes.Internal, "Could not encode an observation")
		}
		sequence++
		const size = 16384
		parts := (len(encoded) + size - 1) / size
		for offset, part := 0, 0; offset < len(encoded); offset, part = offset+size, part+1 {
			end := min(offset+size, len(encoded))
			if !c.send(map[string]any{
				"kind": "record-chunk", "trace": trace, "message": sequence,
				"part": part, "parts": parts, "time": time.Now().UTC().Format(time.RFC3339Nano),
				"data": base64.StdEncoding.EncodeToString(encoded[offset:end]),
			}) {
				return status.Error(codes.ResourceExhausted, "Capture queue full; recording incomplete")
			}
		}
	}
}

func run() (result error) {
	signal.Ignore(syscall.SIGPIPE)
	lease := flag.String("lease", "", "Owned capture lease")
	duration := flag.Duration("duration", 15*time.Minute, "Maximum observer lifetime")
	control := &leaseControl{}
	flag.StringVar(&control.Namespace, "namespace", "", "Owned capture namespace")
	flag.StringVar(&control.Pod, "pod", "", "Selected Pod")
	flag.StringVar(&control.PodUID, "pod-uid", "", "Selected Pod UID")
	flag.StringVar(&control.LeaseUID, "lease-uid", "", "Capture lease UID")
	flag.StringVar(&control.BaselineVersion, "baseline-version", "", "Reviewed baseline version")
	flag.StringVar(&control.HTTPPolicyVersion, "http-policy-version", "", "Reviewed HTTP/80 policy version, empty when absent")
	flag.StringVar(&control.EgressPolicyName, "egress-policy-name", "", "Reviewed namespaced scoped egress policy")
	flag.StringVar(&control.EgressPolicyVersion, "egress-policy-version", "", "Reviewed scoped egress policy version")
	flag.Parse()
	if !regexp.MustCompile(`^[a-f0-9]{24}$`).MatchString(*lease) ||
		*duration <= 0 || *duration > 15*time.Minute {
		return fmt.Errorf("invalid lease or duration")
	}
	control.Lease = *lease
	if control.Namespace == "" {
		return fmt.Errorf("an owned capture target is required")
	}
	cleanup := func() error { return nil }
	if control.Namespace != "" {
		namespaceName := regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
		podName := regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
		if !namespaceName.MatchString(control.Namespace) || !podName.MatchString(control.Pod) ||
			!regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,99}$`).MatchString(control.PodUID) ||
			control.LeaseUID == "" || control.BaselineVersion == "" {
			return fmt.Errorf("invalid capture target")
		}
		if (control.EgressPolicyName == "") != (control.EgressPolicyVersion == "") ||
			(control.EgressPolicyName != "" && !podName.MatchString(control.EgressPolicyName)) {
			return fmt.Errorf("invalid scoped egress policy")
		}
		if err := control.initialize(); err != nil {
			return err
		}
		if err := control.check(); err != nil {
			return err
		}
		var once sync.Once
		var cleanupErr error
		cleanup = func() error {
			once.Do(func() { cleanupErr = control.cleanup() })
			return cleanupErr
		}
		defer func() {
			if err := cleanup(); err != nil {
				result = fmt.Errorf("capture cleanup failed: %w", err)
			}
		}()
	}
	lock, err := acquirePodLock("/host/run", control.PodUID)
	if err != nil {
		return err
	}
	defer lock.Close()
	path := "/host/run/cilium/envoy/sockets/sj-observe-" + *lease + ".sock"
	if _, err := os.Lstat(path); err == nil || !os.IsNotExist(err) {
		return fmt.Errorf("capture socket already exists or could not be inspected")
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	c := &collector{queue: make(chan map[string]any, 256), slots: make(chan struct{}, 8)}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(4<<20), grpc.MaxConcurrentStreams(8))
	extproc.RegisterExternalProcessorServer(server, c)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	deadline := time.Now().Add(*duration)
	if control.ExpiresAt.Before(deadline) {
		deadline = control.ExpiresAt
	}
	ctx, timeout := context.WithDeadline(ctx, deadline)
	defer timeout()
	go func() {
		<-ctx.Done()
		server.Stop()
		if err := cleanup(); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		time.AfterFunc(5*time.Second, func() { os.Exit(1) })
	}()
	controlErrors := make(chan error, 1)
	if control.Namespace != "" {
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if !time.Now().Before(deadline) {
						return
					}
					if err := control.check(); err != nil {
						fmt.Fprintln(os.Stderr, err)
						c.send(map[string]any{"kind": "error", "message": err.Error()})
						controlErrors <- err
						cancel()
						return
					}
				}
			}
		}()
	}
	errors := make(chan error, 1)
	go func() { errors <- server.Serve(listener) }()
	writer := bufio.NewWriterSize(os.Stdout, 65536)
	output := json.NewEncoder(writer)
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return err
	}
	fields := strings.Fields(string(stat[strings.LastIndex(string(stat), ")")+1:]))
	if err := output.Encode(map[string]any{
		"kind": "ready", "lease": *lease, "pid": os.Getpid(), "start_ticks": fields[19],
	}); err != nil {
		return err
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		var value map[string]any
		select {
		case value = <-c.queue:
		case <-ticker.C:
			value = map[string]any{"kind": "health", "traces": c.traces.Load(), "dropped": c.drops.Load()}
		case err := <-errors:
			reason := "stopped"
			if ctx.Err() == context.DeadlineExceeded {
				reason = "expired"
			}
			select {
			case controlErr := <-controlErrors:
				reason, err = "failed", controlErr
			default:
			}
			if encodeErr := c.finish(output, reason); encodeErr != nil {
				return encodeErr
			}
			if flushErr := writer.Flush(); flushErr != nil {
				return flushErr
			}
			return err
		}
		if err := output.Encode(value); err != nil {
			server.Stop()
			return err
		}
		if err := writer.Flush(); err != nil {
			server.Stop()
			return err
		}
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
