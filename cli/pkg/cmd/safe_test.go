package cmd_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/cmd"
	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

func TestSafeAddsDryRunAndRepeatedPreflightWithoutChangingTheRequest(t *testing.T) {
	counts := []int{}
	for _, safe := range []bool{false, true} {
		fake := testutil.New(t)
		var out, errOut bytes.Buffer
		fake.OnCreate = func(dry bool, _ map[string]any) error {
			if !dry {
				items := fake.Resources[lifecycle.API+"/namespaces/workloads/sandboxcontrols?limit=128"].(map[string]any)["items"].([]any)
				status := items[0].(map[string]any)["status"].(map[string]any)
				status["runtime"].(map[string]any)["state"] = "paused"
				status["holds"] = []any{map[string]string{"id": "manual", "kind": "manual", "state": "active", "requestedBy": "human"}}
			}
			return nil
		}
		root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
		args := []string{"pause", "workloads/example"}
		expected := 0
		if safe {
			args = append(args, "--safe")
			expected = 1
		}
		root.SetArgs(args)
		if err := root.ExecuteContext(context.Background()); err != nil {
			t.Fatal(err)
		}
		if fake.Creates(true) != expected || fake.Creates(false) != 1 {
			t.Fatal("incorrect submission mode")
		}
		inspections := 0
		for _, call := range fake.Calls {
			if slices.Contains(call.Args, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/sandboxcontrols.sandbox.straightjacket.dev") {
				inspections++
			}
		}
		if inspections != expected+1 {
			t.Fatal("mandatory protocol check removed or extra preflight not enabled", inspections)
		}
		counts = append(counts, len(fake.Calls))
	}
	if counts[0] >= counts[1] {
		t.Fatal("default mode did not reduce tool/API round trips", counts)
	}
}

func TestFastAndSafeStillRefuseProtectedHolds(t *testing.T) {
	for _, safe := range []bool{false, true} {
		fake := testutil.New(t)
		var out, errOut bytes.Buffer
		items := fake.Resources[lifecycle.API+"/namespaces/workloads/sandboxcontrols?limit=128"].(map[string]any)["items"].([]any)
		status := items[0].(map[string]any)["status"].(map[string]any)
		status["runtime"].(map[string]any)["state"] = "paused"
		status["holds"] = []any{map[string]string{"id": "other", "kind": "coordinated", "state": "active", "requestedBy": "controller"}}
		root := cmd.NewRoot(fake.Factory(t, &out, &errOut))
		args := []string{"resume", "workloads/example"}
		if safe {
			args = append(args, "--safe")
		}
		root.SetArgs(args)
		if err := root.ExecuteContext(context.Background()); err == nil || fake.Creates(false) != 0 {
			t.Fatal("protected hold bypassed", err)
		}
	}
}
