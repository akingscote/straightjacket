package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/cmd"
	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

type sasRunner struct {
	*testutil.Fake
	mode  string
	azure [][]string
}

func (r *sasRunner) Capture(ctx context.Context, args []string, input []byte) ([]byte, error) {
	if !slices.Contains(args, "storage") {
		return r.Fake.Capture(ctx, args, input)
	}
	r.azure = append(r.azure, args)
	if slices.Contains(args, "show") {
		if r.mode == "unreadable" {
			return nil, errors.New("private Azure error")
		}
		return nil, nil
	}
	if !slices.Contains(args, "generate-sas") {
		return nil, errors.New("unexpected Azure operation")
	}
	if r.mode == "signing-error" {
		return nil, errors.New("sig=DO-NOT-LEAK")
	}
	q := url.Values{
		"sp": {"rl"}, "sr": {"c"}, "spr": {"https"}, "sig": {"synthetic-signature"},
		"se":    {args[slices.Index(args, "--expiry")+1]},
		"skoid": {"object"}, "sktid": {"tenant"}, "skt": {"start"}, "ske": {"end"},
		"sks": {"b"}, "skv": {"2023-11-03"}, "sv": {"2023-11-03"},
	}
	switch r.mode {
	case "write":
		q.Set("sp", "rwl")
	case "blob":
		q.Set("sr", "b")
	case "http":
		q.Set("spr", "http,https")
	case "duplicate":
		q.Add("sp", "rwdl")
	case "account-key":
		q.Del("skoid")
	case "expiry":
		q.Set("se", "2099-01-01T00:00:00Z")
	}
	return []byte(q.Encode()), nil
}

func sasFixture(t *testing.T, out, errOut *bytes.Buffer) (*command.Factory, *sasRunner, map[string]any) {
	t.Helper()
	fake := testutil.New(t)
	f := fake.Factory(t, out, errOut)
	runner := &sasRunner{Fake: fake}
	f.Runner = runner
	daemon := fake.Resources["/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/sandbox-controller"].(map[string]any)
	template := daemon["spec"].(map[string]any)["template"].(map[string]any)
	template["spec"] = map[string]any{"containers": []any{map[string]any{
		"name": "controller", "env": []any{
			map[string]string{"name": "SNAPSHOT_STORAGE_ENDPOINT", "value": "https://snapshotfixture.blob.core.windows.net"},
			map[string]string{"name": "SNAPSHOT_STORAGE_CONTAINER", "value": "snapshots"},
			map[string]string{"name": "SNAPSHOT_STORAGE_SUBSCRIPTION", "value": "11111111-2222-3333-4444-555555555555"},
		},
	}}}
	files := []any{}
	for _, name := range []string{"checkpoint.img", "pages.img", "pages_meta.img"} {
		files = append(files, map[string]any{"name": name, "bytes": 1, "sha256": strings.Repeat("a", 64)})
	}
	manifest := map[string]any{
		"operation": map[string]string{"uid": "operation-uid"},
		"pod":       map[string]string{"name": "example", "namespace": "workloads", "uid": testutil.PodUID},
		"artifact": map[string]any{
			"endpoint": "https://snapshotfixture.blob.core.windows.net", "container": "snapshots",
			"prefix": "cluster-one/workloads/" + testutil.PodUID + "/operation-uid", "files": files,
		},
	}
	status := map[string]any{"phase": "Succeeded", "result": map[string]any{"snapshot": manifest}}
	fake.Resources[lifecycle.API+"/namespaces/workloads/sandboxoperations/saved"] = map[string]any{
		"metadata": map[string]string{"name": "saved", "namespace": "workloads", "uid": "operation-uid"},
		"spec":     map[string]string{"action": "snapshot", "podName": "example", "podUID": testutil.PodUID},
		"status":   status,
	}
	fake.OnCreate = func(dry bool, object map[string]any) error {
		if !dry {
			object["status"] = status
		}
		return nil
	}
	return f, runner, manifest
}

func TestSnapshotSASIsOptInReadListAndNeverWrittenToKubernetes(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		t.Run(map[bool]string{false: "existing", true: "new"}[fresh], func(t *testing.T) {
			var out, errOut bytes.Buffer
			f, runner, _ := sasFixture(t, &out, &errOut)
			root := cmd.NewRoot(f)
			args := []string{"operation", "saved", "-n", "workloads"}
			if fresh {
				args = []string{"snapshot", "workloads/example"}
			}
			root.SetArgs(append(args, "--download-sas", "--output", "json"))
			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			var raw map[string]any
			if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
				t.Fatal(err)
			}
			download := raw["download"].(map[string]any)
			u, err := url.Parse(download["snapshot_url"].(string))
			if err != nil || u.Query().Get("sp") != "rl" || !strings.HasSuffix(u.Path, "/operation-uid/") {
				t.Fatal("invalid download URL")
			}
			container, err := url.Parse(download["container_url"].(string))
			if err != nil || container.Path != "/snapshots" || container.RawQuery != u.RawQuery {
				t.Fatal("container SAS and snapshot selector disagree")
			}
			if len(runner.azure) != 2 {
				t.Fatal(runner.azure)
			}
			generate := runner.azure[1]
			for _, flag := range []string{"--as-user", "--https-only", "--auth-mode", "--subscription"} {
				if !slices.Contains(generate, flag) {
					t.Fatal(generate)
				}
			}
			for _, call := range runner.Calls {
				if bytes.Contains(call.Input, []byte("synthetic-signature")) {
					t.Fatal("SAS was written to Kubernetes")
				}
			}
			want := 0
			if fresh {
				want = 1
			}
			if runner.Creates(false) != want || strings.Contains(errOut.String(), "synthetic-signature") {
				t.Fatal("unexpected write or secret diagnostic")
			}
		})
	}
}

func TestSnapshotSASRejectsMismatchedStorageAndUnsafeTokens(t *testing.T) {
	for _, mode := range []string{"endpoint", "prefix", "unreadable", "signing-error", "write", "blob", "http", "duplicate", "account-key", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			var out, errOut bytes.Buffer
			f, runner, manifest := sasFixture(t, &out, &errOut)
			runner.mode = mode
			if mode == "endpoint" {
				manifest["artifact"].(map[string]any)["endpoint"] = "https://other.invalid"
			}
			if mode == "prefix" {
				manifest["artifact"].(map[string]any)["prefix"] = "other/workloads/pod/op"
			}
			root := cmd.NewRoot(f)
			root.SetArgs([]string{"operation", "saved", "-n", "workloads", "--download-sas", "--output", "json"})
			err := root.ExecuteContext(context.Background())
			if err == nil || !strings.Contains(err.Error(), "snapshot remains uploaded") {
				t.Fatal(err)
			}
			if strings.Contains(out.String()+errOut.String()+err.Error(), "DO-NOT-LEAK") ||
				strings.Contains(out.String(), "synthetic-signature") {
				t.Fatal("secret leaked on failure")
			}
			if (mode == "endpoint" || mode == "prefix") && len(runner.azure) != 0 {
				t.Fatal("untrusted destination contacted Azure")
			}
			if runner.Creates(false) != 0 || !strings.Contains(out.String(), `"operation"`) {
				t.Fatal("lost receipt or resubmitted snapshot")
			}
		})
	}
}

func TestSnapshotSASRejectsNonWaitingAndNonJSONRequestsBeforeExecution(t *testing.T) {
	for _, args := range [][]string{
		{"snapshot", "workloads/example", "--download-sas"},
		{"snapshot", "workloads/example", "--download-sas", "--output", "json", "--dry-run"},
		{"snapshot", "workloads/example", "--download-sas", "--output", "json", "--wait=false"},
		{"operation", "saved", "-n", "workloads", "--download-sas"},
	} {
		var out, errOut bytes.Buffer
		f, runner, _ := sasFixture(t, &out, &errOut)
		root := cmd.NewRoot(f)
		root.SetArgs(args)
		if err := root.ExecuteContext(context.Background()); err == nil || len(runner.Calls) != 0 || len(runner.azure) != 0 {
			t.Fatal("invalid request contacted tools", err)
		}
	}
}
