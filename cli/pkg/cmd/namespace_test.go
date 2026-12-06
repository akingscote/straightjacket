package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/cmd"
	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

func namespaceFixture(t *testing.T, paused bool) (*testutil.Fake, []any) {
	t.Helper()
	fake := testutil.New(t)
	var pods, controls []any
	for index, name := range []string{"example", "second"} {
		pod := testutil.Pod()
		uid := fmt.Sprintf("pod-%d", index)
		pod["metadata"].(map[string]any)["name"] = name
		pod["metadata"].(map[string]any)["uid"] = uid
		pods = append(pods, pod)
		fake.Resources["/api/v1/namespaces/workloads/pods/"+name] = pod
		control := testutil.Control()
		control["metadata"].(map[string]any)["uid"] = "control-" + uid
		control["spec"].(map[string]any)["podName"] = name
		control["spec"].(map[string]any)["podUID"] = uid
		status := control["status"].(map[string]any)
		status["runtime"].(map[string]any)["podUID"] = uid
		if paused {
			status["runtime"].(map[string]any)["state"] = "paused"
			status["holds"] = []any{map[string]string{"id": uid, "kind": "manual", "state": "active", "requestedBy": "human"}}
		}
		controls = append(controls, control)
	}
	fake.Resources["/api/v1/namespaces/workloads/pods?limit=128"] = map[string]any{"items": pods}
	fake.Resources[lifecycle.API+"/namespaces/workloads/sandboxcontrols?limit=128"] = map[string]any{"items": controls}
	fake.OnCreate = func(dry bool, object map[string]any) error {
		if dry {
			return nil
		}
		spec := object["spec"].(map[string]any)
		for _, raw := range controls {
			control := raw.(map[string]any)
			if control["spec"].(map[string]any)["podUID"] != spec["podUID"] {
				continue
			}
			status := control["status"].(map[string]any)
			if spec["action"] == "pause" {
				status["runtime"].(map[string]any)["state"] = "paused"
				status["holds"] = []any{map[string]string{"id": "manual", "kind": "manual", "state": "active", "requestedBy": "human"}}
			} else {
				status["runtime"].(map[string]any)["state"] = "running"
				status["holds"] = []any{}
			}
		}
		return nil
	}
	return fake, controls
}

type concurrentNamespaceRunner struct {
	*testutil.Fake
	started chan struct{}
	release chan struct{}
}

func (runner *concurrentNamespaceRunner) Capture(ctx context.Context, args []string, input []byte) ([]byte, error) {
	if slices.Contains(args, "create") && !slices.Contains(args, "--dry-run=server") {
		runner.started <- struct{}{}
		select {
		case <-runner.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return runner.Fake.Capture(ctx, args, input)
}

func TestNamespacePauseSubmitsPodsConcurrentlyAndReportsEveryIdentity(t *testing.T) {
	fake, _ := namespaceFixture(t, false)
	var out, errOut bytes.Buffer
	factory := fake.Factory(t, &out, &errOut)
	runner := &concurrentNamespaceRunner{Fake: fake, started: make(chan struct{}, 2), release: make(chan struct{})}
	factory.Runner = runner
	root := cmd.NewRoot(factory)
	root.SetArgs([]string{"pause", "--namespace", "workloads", "--output", "json"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	for range 2 {
		select {
		case <-runner.started:
		case <-ctx.Done():
			close(runner.release)
			<-done
			t.Fatal("namespace writes were serialized")
		}
	}
	close(runner.release)
	if err := <-done; err != nil {
		t.Fatal(err, out.String(), errOut.String())
	}
	var result struct {
		Eligible int                                      `json:"eligible"`
		Results  []struct{ Pod, State, Operation string } `json:"results"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Eligible != 2 || len(result.Results) != 2 || fake.Creates(false) != 2 || fake.Creates(true) != 0 {
		t.Fatal(out.String())
	}
	for _, row := range result.Results {
		if row.State != "Succeeded" || row.Operation == "" {
			t.Fatal(row)
		}
	}
}

func TestNamespaceResumePreservesProtectedHoldAndReturnsPartialFailure(t *testing.T) {
	fake, controls := namespaceFixture(t, true)
	protected := controls[1].(map[string]any)["status"].(map[string]any)
	protected["holds"] = []any{map[string]string{"id": "protected", "kind": "coordinated", "state": "active", "requestedBy": "other"}}
	var out, errOut bytes.Buffer
	root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
	root.SetArgs([]string{"resume", "-n", "workloads", "--output", "json"})
	if err := root.ExecuteContext(context.Background()); err == nil {
		t.Fatal("partial failure reported success")
	}
	if fake.Creates(false) != 1 || protected["runtime"].(map[string]any)["state"] != "paused" ||
		!strings.Contains(out.String(), "protected pause hold") {
		t.Fatal("protected hold changed or failure omitted", out.String())
	}
}

func TestNamespaceSelectionDryRunAndSpecificPodRemainDistinct(t *testing.T) {
	for _, test := range []struct {
		args []string
		dry  int
	}{
		{[]string{"pause", "-n", "workloads", "--dry-run"}, 2},
		{[]string{"pause", "example", "-n", "workloads", "--dry-run"}, 1},
	} {
		fake, _ := namespaceFixture(t, false)
		var out, errOut bytes.Buffer
		root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
		root.SetArgs(test.args)
		if err := root.ExecuteContext(context.Background()); err != nil {
			t.Fatal(err)
		}
		if fake.Creates(false) != 0 || fake.Creates(true) != test.dry {
			t.Fatal("scope or dry-run changed")
		}
	}
}

func TestNamespaceTargetsAreBoundedPinnedAndNeverPlatformScope(t *testing.T) {
	for _, mode := range []string{"platform", "replacement", "empty", "limit", "snapshot", "pod-uid"} {
		t.Run(mode, func(t *testing.T) {
			fake, _ := namespaceFixture(t, false)
			args := []string{"pause", "-n", "workloads", "--output", "json"}
			switch mode {
			case "platform":
				args = []string{"pause", "-n", "kube-system"}
			case "snapshot":
				args = []string{"snapshot", "-n", "workloads"}
			case "pod-uid":
				args = append(args, "--pod-uid", "one")
			case "empty":
				fake.Resources["/api/v1/namespaces/workloads/pods?limit=128"] = map[string]any{"items": []any{}}
			case "limit":
				fake.Resources["/api/v1/namespaces/workloads/pods?limit=128"] = map[string]any{"items": make([]any, 257)}
			case "replacement":
				fake.OnRead = func(path string) {
					if path == "/api/v1/namespaces/workloads/pods/example" || path == "/api/v1/namespaces/workloads/pods/second" {
						fake.Resources[path].(map[string]any)["metadata"].(map[string]any)["uid"] = "replacement"
					}
				}
			}
			var out, errOut bytes.Buffer
			root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
			root.SetArgs(args)
			if err := root.ExecuteContext(context.Background()); err == nil || fake.Creates(false) != 0 {
				t.Fatal("unsafe namespace operation submitted", err)
			}
		})
	}
}
