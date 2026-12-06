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

func TestDefaultKubeconfigNeedsNoAliasAndPinsResolvedContext(t *testing.T) {
	fake := testutil.New(t)
	var out, errOut bytes.Buffer
	f := fake.Factory(t, &out, &errOut)
	f.Cluster = ""
	f.ConfigPath = filepath.Join(t.TempDir(), "must-not-be-created.json")
	fake.OnRead = func(_ string) { fake.CurrentContext = "other-context" }
	var stream []string
	fake.OnStream = func(_ context.Context, args []string, _ io.Writer) error {
		stream = args
		return nil
	}
	root := cmd.NewRoot(f)
	root.SetArgs([]string{"trace", "syscalls", "workloads/example"})
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(stream, " "), "--context lab-context") || slices.Contains(stream, "--kubeconfig") {
		t.Fatal(stream)
	}
	if !strings.Contains(errOut.String(), "Context: lab-context") {
		t.Fatal(errOut.String())
	}
	if _, err := os.Stat(f.ConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("default mode wrote alias metadata", err)
	}
	for _, call := range fake.Calls {
		if slices.Contains(call.Args, "--raw") && !strings.Contains(strings.Join(call.Args, " "), "--context lab-context") {
			t.Fatal("operation followed a changed current context", call.Args)
		}
	}
}

func TestKubeconfigOverridesAndMergedEnvironmentReachAdapters(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		fake := testutil.New(t)
		var out, errOut bytes.Buffer
		f := fake.Factory(t, &out, &errOut)
		f.Cluster = ""
		t.Setenv("KUBECONFIG", "one.yaml"+string(os.PathListSeparator)+"two.yaml")
		args := []string{"collect", "--context", "chosen", "--sources", "packets", "--acknowledge-sensitive"}
		if explicit {
			args = append(args, "--kubeconfig", "override.yaml")
		}
		var stream []string
		fake.OnStream = func(_ context.Context, args []string, _ io.Writer) error { stream = args; return nil }
		root := cmd.NewRoot(f)
		root.SetArgs(args)
		if err := root.ExecuteContext(context.Background()); err != nil {
			t.Fatal(err)
		}
		first, _ := filepath.Abs("one.yaml")
		second, _ := filepath.Abs("two.yaml")
		if !slices.Contains(stream, "KUBECONFIG="+first+string(os.PathListSeparator)+second) ||
			!strings.Contains(strings.Join(stream, " "), "--context chosen") {
			t.Fatal(stream)
		}
		if explicit {
			absolute, _ := filepath.Abs("override.yaml")
			if !strings.Contains(strings.Join(stream, " "), "--kubeconfig "+absolute) {
				t.Fatal(stream)
			}
		} else if slices.Contains(stream, "--kubeconfig") {
			t.Fatal("merged kubeconfigs replaced with an empty filename", stream)
		}
		for _, call := range fake.Calls {
			if slices.Contains(call.Args, "current-context") {
				t.Fatal("explicit context was ignored")
			}
		}
	}
}

func TestInvalidSelectionsNeverFallBackOrStartStreams(t *testing.T) {
	for _, selection := range []string{"missing-context", "empty-current", "missing-alias", "conflict"} {
		t.Run(selection, func(t *testing.T) {
			fake := testutil.New(t)
			var out, errOut bytes.Buffer
			f := fake.Factory(t, &out, &errOut)
			f.Cluster = ""
			args := []string{"logs", "workloads/example"}
			switch selection {
			case "missing-context":
				fake.ContextErrors = map[string]error{"missing": errors.New("context does not exist")}
				args = append(args, "--context", "missing")
			case "empty-current":
				fake.CurrentContext = ""
			case "missing-alias":
				args = append(args, "--cluster", "missing")
			case "conflict":
				args = append(args, "--cluster", "lab", "--context", "other")
			}
			fake.OnStream = func(_ context.Context, _ []string, _ io.Writer) error {
				t.Fatal("invalid selection started a stream")
				return nil
			}
			root := cmd.NewRoot(f)
			root.SetArgs(args)
			if err := root.ExecuteContext(context.Background()); err == nil {
				t.Fatal("invalid selection accepted")
			}
			if fake.Creates(false) != 0 {
				t.Fatal("invalid selection performed a write")
			}
		})
	}
}
