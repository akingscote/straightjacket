package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/cmd"
	"github.com/akingscote/straightjacket/cli/pkg/config"
	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

func TestOneLinePauseUsesTheExistingControllerAndReportsFreshRuntime(t *testing.T) {
	fake := testutil.New(t)
	var out, errOut bytes.Buffer
	f := fake.Factory(t, &out, &errOut)
	fake.OnCreate = func(dry bool, _ map[string]any) error {
		if !dry {
			items := fake.Resources[lifecycle.API+"/namespaces/workloads/sandboxcontrols?limit=128"].(map[string]any)["items"].([]any)
			status := items[0].(map[string]any)["status"].(map[string]any)
			status["runtime"].(map[string]any)["state"] = "paused"
			status["holds"] = []any{map[string]string{"id": "op-uid", "kind": "manual", "requestedBy": "human-test", "state": "active"}}
		}
		return nil
	}
	root := cmd.NewRoot(f)
	root.SetArgs([]string{"pause", "workloads/example", "--cluster", "lab"})
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Succeeded; sandbox paused") {
		t.Fatal(out.String())
	}
	if !strings.Contains(errOut.String(), "Pause has no expiry") {
		t.Fatal(errOut.String())
	}
	if fake.Creates(true) != 0 || fake.Creates(false) != 1 {
		t.Fatal("expected one create without optional dry-run")
	}
}

func TestDryRunCreatesNothingAndExposesOnlyReviewedRequest(t *testing.T) {
	fake := testutil.New(t)
	var out, errOut bytes.Buffer
	root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
	root.SetArgs([]string{"snapshot", "example", "-n", "workloads", "--cluster", "lab", "--dry-run"})
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(out.Bytes(), &value); err != nil {
		t.Fatal(out.String(), err)
	}
	if value["spec"].(map[string]any)["action"] != "snapshot" || fake.Creates(false) != 0 {
		t.Fatal(value)
	}
	if _, ok := value["status"]; ok {
		t.Fatal("dry-run request contained status")
	}
	if !strings.Contains(errOut.String(), "in-cluster controller uploads checkpoint.img, pages.img, pages_meta.img and manifest.json") {
		t.Fatal(errOut.String())
	}
}

func TestInvalidCommandsNeverContactKubernetes(t *testing.T) {
	for _, args := range [][]string{
		{"pause"}, {"pause", "workloads/example", "--timeout", "0s"},
		{"pause", "other/example", "-n", "workloads"},
		{"logs", "workloads/example", "--tail", "-1"},
		{"trace", "http", "workloads/example"},
		{"trace", "syscalls", "workloads/example", "--after", "1"},
		{"trace", "dns", "workloads/example", "--policy"},
		{"trace", "unknown", "workloads/example"},
		{"collect"}, {"collect", "--sources", "http", "--acknowledge-sensitive"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			fake := testutil.New(t)
			var out, errOut bytes.Buffer
			root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
			root.SetArgs(args)
			if err := root.ExecuteContext(context.Background()); err == nil {
				t.Fatal("accepted invalid request")
			}
			if len(fake.Calls) != 0 {
				t.Fatal("invalid request contacted tools")
			}
		})
	}
}

func TestTraceAdaptersPinIdentitiesAndNeverStartCollectionImplicitly(t *testing.T) {
	for _, source := range []string{"syscalls", "runtime", "network", "dns", "http", "packets"} {
		t.Run(source, func(t *testing.T) {
			fake := testutil.New(t)
			var out, errOut bytes.Buffer
			root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
			args := []string{"trace", source, "workloads/example", "--cluster", "lab"}
			if source == "http" || source == "packets" {
				args = append(args, "--acknowledge-sensitive")
			}
			root.SetArgs(args)
			var stream []string
			fake.OnStream = func(_ context.Context, args []string, out io.Writer) error {
				stream = args
				_, err := io.WriteString(out, "{\"kind\":\"gap\"}\n")
				return err
			}
			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			joined := strings.Join(stream, " ")
			if !strings.Contains(joined, "--pod-uid "+testutil.PodUID) || slices.Contains(stream, "serve") || strings.Contains(joined, "companion") {
				t.Fatal(joined)
			}
			if source == "syscalls" || source == "runtime" {
				if !strings.Contains(joined, "--context lab-context") || !strings.Contains(joined, "--server https://kube.example.test") {
					t.Fatal(joined)
				}
			} else if !strings.Contains(joined, "--cluster-uid cluster-one") {
				t.Fatal(joined)
			}
			if !strings.Contains(out.String(), `"kind":"gap"`) {
				t.Fatal("loss notices lost")
			}
			if fake.Creates(false) != 0 {
				t.Fatal("trace created a controller operation")
			}
		})
	}
}

func TestCollectionRequiresExplicitRoutingAcknowledgementAndPinsBothIdentities(t *testing.T) {
	fake := testutil.New(t)
	var out, errOut bytes.Buffer
	root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
	root.SetArgs([]string{"collect", "--cluster", "lab", "--sources", "network,dns,http,packets",
		"--acknowledge-sensitive", "--acknowledge-loopback", "--acknowledge-http-routing"})
	var stream []string
	fake.OnStream = func(_ context.Context, args []string, _ io.Writer) error {
		stream = args
		return errors.New("fixture collector ended")
	}
	err := root.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "fixture collector") {
		t.Fatal(err)
	}
	joined := strings.Join(stream, " ")
	for _, expected := range []string{"serve", "--cluster-uid cluster-one", "--server https://kube.example.test", "--acknowledge-http-routing"} {
		if !strings.Contains(joined, expected) {
			t.Fatal(joined)
		}
	}
}

func TestMulticontainerLogsNeedASelectionAndUseFixedArguments(t *testing.T) {
	fake := testutil.New(t)
	var out, errOut bytes.Buffer
	pod := fake.Resources["/api/v1/namespaces/workloads/pods/example"].(map[string]any)
	pod["spec"].(map[string]any)["containers"] = []any{map[string]string{"name": "app"}, map[string]string{"name": "sidecar"}}
	root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
	root.SetArgs([]string{"logs", "workloads/example"})
	if err := root.ExecuteContext(context.Background()); err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Fatal(err)
	}

	root = cmd.NewRoot(fake.Factory(t, &out, &errOut))
	root.SetArgs([]string{"logs", "workloads/example", "-c", "app", "--previous", "--tail", "20"})
	var stream []string
	fake.OnStream = func(_ context.Context, args []string, _ io.Writer) error { stream = args; return nil }
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(stream, " ")
	if !strings.Contains(joined, "-c app") || !strings.Contains(joined, "--previous") || strings.Contains(joined, "--follow") || !strings.Contains(joined, "--tail=20") {
		t.Fatal(joined)
	}
}

func TestResumeAndSnapshotWaitForFreshRunningState(t *testing.T) {
	for _, action := range []string{"resume", "snapshot"} {
		t.Run(action, func(t *testing.T) {
			fake := testutil.New(t)
			var out, errOut bytes.Buffer
			items := fake.Resources[lifecycle.API+"/namespaces/workloads/sandboxcontrols?limit=128"].(map[string]any)["items"].([]any)
			state := items[0].(map[string]any)["status"].(map[string]any)
			if action == "resume" {
				state["runtime"].(map[string]any)["state"] = "paused"
				state["holds"] = []any{map[string]string{"id": "manual-hold", "kind": "manual", "requestedBy": "human-test", "state": "active"}}
			}
			fake.OnCreate = func(dry bool, value map[string]any) error {
				if !dry {
					state["runtime"].(map[string]any)["state"] = "running"
					state["holds"] = []any{}
					if action == "snapshot" {
						value["status"] = map[string]any{"phase": "Succeeded", "result": map[string]any{
							"snapshot": map[string]any{"schemaVersion": 1, "artifact": map[string]string{"prefix": "owned/record"}},
						}}
					}
				}
				return nil
			}
			root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
			root.SetArgs([]string{action, "workloads/example", "--cluster", "lab", "-o", "json"})
			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			var result map[string]any
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result["control"].(map[string]any)["status"].(map[string]any)["runtime"].(map[string]any)["state"] != "running" {
				t.Fatal(result)
			}
			if fake.Creates(true) != 0 || fake.Creates(false) != 1 {
				t.Fatal("extra actions")
			}
		})
	}
}

func TestConfigurationCommandVerifiesThenPinsAliasWithoutChangingKubeconfig(t *testing.T) {
	fake := testutil.New(t)
	var out, errOut bytes.Buffer
	f := fake.Factory(t, &out, &errOut)
	file := filepath.Join(t.TempDir(), "existing.kubeconfig")
	original := []byte("existing-private-credential-fixture")
	if err := os.WriteFile(file, original, 0600); err != nil {
		t.Fatal(err)
	}
	root := cmd.NewRoot(f)
	root.SetArgs([]string{"config", "add", "another", "--context", "lab-context", "--kubeconfig", file})
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	value, err := config.Load(f.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if value.Clusters["another"].UID != "cluster-one" || value.Clusters["another"].Kubeconfig != file {
		t.Fatal(value)
	}
	retained, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(retained, original) {
		t.Fatal("kubeconfig changed")
	}
	if fake.Creates(false) != 0 {
		t.Fatal("configuration wrote Kubernetes resources")
	}
}
