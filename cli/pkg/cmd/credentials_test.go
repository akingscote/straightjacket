package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/cmd"
	"github.com/akingscote/straightjacket/cli/pkg/credentials"
)

func credentialArgs() []string {
	return []string{"credentials", "configure", "--cluster", "lab", "-n", "workloads", "--selector", "app=worker",
		"--upstream", "api.example.test", "--path", "/v1/chat", "--secret", "provider-key"}
}

func TestCredentialCommandDefaultsToPreviewAndAppliesOnlyExplicitly(t *testing.T) {
	for _, apply := range []bool{false, true} {
		t.Run(map[bool]string{true: "apply", false: "preview"}[apply], func(t *testing.T) {
			f := testutil.CredentialGateway(t)
			var out, errOut bytes.Buffer
			root := cmd.NewRoot(f.Factory(t, &out, &errOut))
			args := credentialArgs()
			if apply {
				args = append(args, "--apply")
			}
			root.SetArgs(args)
			if err := root.ExecuteContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			if f.Creates(true) != 5 {
				t.Fatal("missing dry-runs")
			}
			if apply {
				var result credentials.Result
				if err := json.Unmarshal(out.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if len(result.Applied) != 5 || f.Creates(false) != 5 {
					t.Fatal(result)
				}
			} else if f.Creates(false) != 0 || !strings.Contains(out.String(), "Dry-run passed") {
				t.Fatal(out.String())
			}
			for _, text := range []string{"POST https://api.example.test/v1/chat (path prefix)",
				"values not read", "not verified"} {
				if !strings.Contains(errOut.String(), text) {
					t.Fatal(errOut.String())
				}
			}
		})
	}
}

func TestCredentialRenderIsOfflineAndRejectsCredentialValues(t *testing.T) {
	for _, extra := range [][]string{{"--render"}, {"--render", "--apply"}, {"--credential", "secret-value"}, {"--header", "Host"}, {"--selector", "app in (worker)"}} {
		t.Run(strings.Join(extra, " "), func(t *testing.T) {
			f := testutil.New(t)
			var out, errOut bytes.Buffer
			root := cmd.NewRoot(f.Factory(t, &out, &errOut))
			root.SetArgs(append(credentialArgs(), extra...))
			err := root.ExecuteContext(context.Background())
			if len(extra) == 1 {
				if err != nil {
					t.Fatal(err)
				}
				var manifests []credentials.Document
				if err = json.Unmarshal(out.Bytes(), &manifests); err != nil || len(manifests) != 5 {
					t.Fatal(err, out.String())
				}
			} else if err == nil {
				t.Fatal("accepted invalid request")
			}
			if len(f.Calls) != 0 {
				t.Fatal("invalid/offline command invoked tools")
			}
		})
	}
}

func TestCredentialCommandReportsPartialUncertainty(t *testing.T) {
	f := testutil.CredentialGateway(t)
	n := 0
	f.OnWrite = func(_ string, dry bool, _ map[string]any) error {
		if !dry {
			n++
			if n == 3 {
				return errors.New("disconnected")
			}
		}
		return nil
	}
	var out, errOut bytes.Buffer
	root := cmd.NewRoot(f.Factory(t, &out, &errOut))
	root.SetArgs(append(credentialArgs(), "--apply"))
	err := root.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "2 completed writes; no rollback") {
		t.Fatal(err)
	}
	var result credentials.Result
	if err = json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Applied) != 2 || result.Uncertain == "" || n != 3 {
		t.Fatal(result, n)
	}
}

func TestTransparentCredentialCommandKeepsProviderURL(t *testing.T) {
	f := testutil.TransparentCredentials(t)
	var out, errOut bytes.Buffer
	root := cmd.NewRoot(f.Factory(t, &out, &errOut))
	root.SetArgs(append(credentialArgs(), "--transparent", "--apply"))
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.Creates(true) != 1 || f.Creates(false) != 1 || !strings.Contains(errOut.String(), "Workload URL: https://api.example.test/v1/chat") {
		t.Fatal(out.String(), errOut.String())
	}
	if strings.Contains(errOut.String(), "http://credential-gateway") {
		t.Fatal("gateway URL leaked into transparent configuration")
	}
}
func TestReviewedTransparentPlanIsRevalidatedBeforeApply(t *testing.T) {
	for _, changed := range []bool{false, true} {
		f := testutil.TransparentCredentials(t)
		plan, err := credentials.Prepare(context.Background(), f.Client(), testutil.TransparentRoute())
		if err != nil {
			t.Fatal(err)
		}
		if changed {
			plan.Server = "https://different.example.test"
		}
		data, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "review.json")
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		root := cmd.NewRoot(f.Factory(t, &out, &errOut))
		root.SetArgs([]string{"credentials", "apply-reviewed", "--cluster", "lab", "--plan-file", path})
		err = root.ExecuteContext(context.Background())
		if changed {
			if err == nil || f.Creates(false) != 0 {
				t.Fatal("retargeted review accepted", err)
			}
		} else if err != nil || f.Creates(false) != 1 {
			t.Fatal(err, out.String())
		}
	}
}

func TestCredentialStatusDoesNotRequireOrReadSecretObjects(t *testing.T) {
	f := testutil.CredentialGateway(t)
	var out, errOut bytes.Buffer
	root := cmd.NewRoot(f.Factory(t, &out, &errOut))
	root.SetArgs([]string{"credentials", "status", "--cluster", "lab"})
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result["ready"] != true || result["secret_values_read"] != false {
		t.Fatal(result)
	}
	for _, call := range f.Calls {
		if strings.Contains(strings.Join(call.Args, " "), "secret") || len(call.Input) != 0 {
			t.Fatal("status read a Secret or invoked a write", call.Args)
		}
	}
}
