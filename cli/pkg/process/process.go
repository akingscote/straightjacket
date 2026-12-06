// Package process executes fixed argument vectors with bounded capture and cleanup.
package process

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

type Runner interface {
	Capture(context.Context, []string, []byte) ([]byte, error)
	Stream(context.Context, []string, io.Writer, io.Writer) error
}

type Exec struct{}

type bounded struct {
	buffer   bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	exceeded bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > b.limit {
		b.exceeded = true
		b.cancel()
		return 0, errors.New("tool output exceeded its size limit")
	}
	return b.buffer.Write(p)
}

var credentials = regexp.MustCompile(`(?i)(bearer\s+|(?:token|password|secret)=)[^\s]+`)
var ansi = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)

func diagnostic(value string) string {
	if strings.Contains(value, "PRIVATE KEY") || strings.Contains(value, "client-key-data:") {
		return "sensitive tool diagnostic withheld"
	}
	value = credentials.ReplaceAllString(ansi.ReplaceAllString(value, ""), "${1}[redacted]")
	if len(value) > 1500 {
		value = value[len(value)-1500:]
	}
	return strings.TrimSpace(value)
}

func (Exec) Capture(parent context.Context, args []string, input []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	output := &bounded{limit: 4 << 20, cancel: cancel}
	err := execute(ctx, cancel, args, input, output, nil)
	if output.exceeded {
		return nil, errors.New("tool output exceeded the 4 MiB limit")
	}
	return output.buffer.Bytes(), err
}

func (Exec) Stream(parent context.Context, args []string, out, errOut io.Writer) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	return execute(ctx, cancel, args, nil, out, errOut)
}

func execute(ctx context.Context, cancel context.CancelFunc, args []string, input []byte, out, errOut io.Writer) error {
	if len(args) == 0 {
		return errors.New("missing executable")
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout = out
	errorsOut := &bounded{limit: 64 << 10, cancel: cancel}
	cmd.Stderr = errorsOut
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "PULUMI_") && !strings.HasPrefix(entry, "STRAIGHTJACKET_LIVE_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", args[0], err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		// Native adapters receive SIGTERM first so they can release memberships.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		var stopped error
		select {
		case stopped = <-done:
		case <-time.After(30 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
			return errors.New("adapter did not stop within 30 seconds; cleanup is unconfirmed")
		}
		if errorsOut.exceeded {
			return errors.New("tool diagnostics exceeded the 64 KiB limit")
		}
		if !expectedStop(stopped) {
			return fmt.Errorf("adapter cleanup failed: %s", diagnostic(errorsOut.buffer.String()))
		}
		return ctx.Err()
	}

	message := diagnostic(errorsOut.buffer.String())
	if err != nil {
		if message == "" {
			message = err.Error()
		}
		return fmt.Errorf("tool failed: %s", message)
	}
	if message != "" && errOut != nil {
		fmt.Fprintln(errOut, message)
	}
	return nil
}

func expectedStop(err error) bool {
	if err == nil {
		return true
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	if exit.ExitCode() == 130 || exit.ExitCode() == 143 {
		return true
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && (status.Signal() == syscall.SIGTERM || status.Signal() == syscall.SIGINT)
}
