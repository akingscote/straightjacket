package cmd_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/cmd"
)

func TestPCAPExportPinsReplayAndWritesAbsolutePathsWithoutStartingCollection(t *testing.T) {
	fake := testutil.New(t)
	var out, errOut bytes.Buffer
	root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
	file := filepath.Join(t.TempDir(), "evidence.pcap")
	broker := strings.Repeat("a", 32)
	root.SetArgs([]string{"export", "pcap", "--cluster", "lab", "--file", file,
		"--broker-id", broker, "--after", "0", "--through", "42", "--acknowledge-sensitive"})
	var argv []string
	fake.OnStream = func(_ context.Context, args []string, output io.Writer) error {
		argv = args
		_, err := io.WriteString(output, `{"packets":3,"coverage":"retained only"}`)
		return err
	}
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	for _, expected := range []string{"network-telemetry", "export-pcap", "--cluster-uid cluster-one",
		"--broker-id " + broker, "--after 0", "--through 42", "--output " + file,
		"--metadata-output " + file + ".metadata.jsonl"} {
		if !strings.Contains(joined, expected) {
			t.Fatal(joined)
		}
	}
	if slices.Contains(argv, "serve") || fake.Creates(false) != 0 {
		t.Fatal("export started collection or changed cluster resources")
	}
}

func TestPCAPInvalidScopeAndOverwriteFailBeforeTools(t *testing.T) {
	file := filepath.Join(t.TempDir(), "existing.pcap")
	if err := os.WriteFile(file, []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"pcap", "start", "--node", "node-one", "--acknowledge-sensitive"},
		{"pcap", "start", "--node", "../host", "--acknowledge-node-wide", "--acknowledge-sensitive"},
		{"pcap", "stop", "not-a-session"},
		{"export", "pcap", "--file", file, "--broker-id", strings.Repeat("a", 32), "--after", "0", "--acknowledge-sensitive"},
		{"export", "pcap", "--file", "new.pcap", "--broker-id", strings.Repeat("a", 32), "--acknowledge-sensitive"},
		{"export", "pcap", "--file", "new.pcap", "--after", "10", "--through", "1", "--broker-id", strings.Repeat("a", 32), "--acknowledge-sensitive"},
		{"export", "pcap", "--file", "new.pcap", "--session", strings.Repeat("a", 32), "--after", "0", "--acknowledge-sensitive"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			fake := testutil.New(t)
			var out, errOut bytes.Buffer
			root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
			root.SetArgs(args)
			if err := root.ExecuteContext(context.Background()); err == nil || len(fake.Calls) != 0 {
				t.Fatal("invalid capture/export contacted tools", err, fake.Calls)
			}
		})
	}
}

func TestNodeCaptureCommandsUseIndependentExactSessionsAndPropagateFailures(t *testing.T) {
	session := strings.Repeat("b", 32)
	for _, args := range [][]string{
		{"pcap", "start", "--node", "node-one", "--node-uid", "node-uid", "--duration", "30s",
			"--max-mib", "16", "--acknowledge-node-wide", "--acknowledge-sensitive"},
		{"start", "pcap", "--node", "node-one", "--node-uid", "node-uid", "--duration", "30s",
			"--max-mib", "16", "--acknowledge-node-wide", "--acknowledge-sensitive"},
		{"pcap", "stop", session},
		{"pcap", "status", session},
		{"export", "pcap", "--session", session, "--file", filepath.Join(t.TempDir(), "node.pcap"), "--acknowledge-sensitive"},
	} {
		fake := testutil.New(t)
		var out, errOut bytes.Buffer
		root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
		root.SetArgs(append(args, "--cluster", "lab"))
		var argv []string
		fake.OnStream = func(_ context.Context, values []string, _ io.Writer) error {
			argv = values
			return errors.New("fixture: cleanup uncertain")
		}
		if err := root.ExecuteContext(context.Background()); err == nil || !strings.Contains(err.Error(), "cleanup uncertain") {
			t.Fatal(err)
		}
		joined := strings.Join(argv, " ")
		if !strings.Contains(joined, "node-pcap") || !strings.Contains(joined, "--cluster-uid cluster-one") {
			t.Fatal(joined)
		}
		if args[0] == "start" || args[1] == "start" || args[1] == "stop" {
			for _, expected := range []string{"--context lab-context", "--server https://kube.example.test", "--kubeconfig"} {
				if !strings.Contains(joined, expected) {
					t.Fatal(joined)
				}
			}
		}
		if fake.Creates(false) != 0 {
			t.Fatal("node capture wrote Kubernetes resources")
		}
	}
}
