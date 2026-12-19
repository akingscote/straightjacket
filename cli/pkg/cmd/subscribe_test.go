package cmd_test

import (
	"context"
	"io"
	"path/filepath"
	"slices"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/cmd"
)

func TestSubscribeResolvesSavedMetadataWithoutKubernetes(t *testing.T) {
	fake := testutil.New(t)
	f := fake.Factory(t, io.Discard, io.Discard)
	root := cmd.NewRoot(f)
	root.SetArgs([]string{"subscribe", "--cluster", "lab", "--workload", "team/agent", "--container", "app",
		"--include-sandbox", "--signal", "http", "--signal", "application", "--group", "audit", "--acknowledge-sensitive"})
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fake.Calls) != 1 {
		t.Fatal("subscribe should only invoke the Kafka adapter")
	}
	args := fake.Calls[0].Args
	for _, option := range []string{"subscribe", "--cluster-uid=cluster-one", filepath.Join(filepath.Dir(f.ConfigPath), "signals", "lab"),
		"--workload=team/agent", "--container=app", "--include-sandbox", "--signal=http", "--signal=application", "--group=audit"} {
		if !slices.Contains(args, option) {
			t.Fatalf("missing %q in %v", option, args)
		}
	}
}

func TestSubscribeWithoutClusterAccessOrImplicitFallback(t *testing.T) {
	fake := testutil.New(t)
	f := fake.Factory(t, io.Discard, io.Discard)
	f.Cluster = ""
	reader := t.TempDir()
	for _, args := range [][]string{
		{"--reader-dir", reader},
		{"--acknowledge-sensitive"},
		{"--reader-dir", reader, "--acknowledge-sensitive", "--cluster", "missing"},
	} {
		root := cmd.NewRoot(f)
		root.SetArgs(append([]string{"subscribe"}, args...))
		if root.ExecuteContext(context.Background()) == nil || len(fake.Calls) != 0 {
			t.Fatal("invalid subscription reached the adapter")
		}
	}
	f.Cluster = ""
	root := cmd.NewRoot(f)
	root.SetArgs([]string{"subscribe", "--reader-dir", reader, "--acknowledge-sensitive", "--all"})
	if err := root.ExecuteContext(context.Background()); err != nil || len(fake.Calls) != 1 || !slices.Contains(fake.Calls[0].Args, reader) {
		t.Fatal("distributed reader unexpectedly required a cluster alias", err)
	}
}
