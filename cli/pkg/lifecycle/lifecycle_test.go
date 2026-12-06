package lifecycle_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

func objects(t *testing.T) (kube.Pod, lifecycle.Control) {
	var pod kube.Pod
	var control lifecycle.Control
	testutil.JSON(t, testutil.Pod(), &pod)
	testutil.JSON(t, testutil.Control(), &control)
	return pod, control
}

func TestProtectedHoldsStaleStateAndSnapshotSafety(t *testing.T) {
	for _, test := range []struct {
		name, action string
		change       func(*lifecycle.Control)
	}{
		{"stale", "pause", func(c *lifecycle.Control) { c.Status.Runtime.ObservedAt = time.Now().Add(-time.Minute) }},
		{"future", "pause", func(c *lifecycle.Control) { c.Status.Runtime.ObservedAt = time.Now().Add(time.Minute) }},
		{"unknown", "pause", func(c *lifecycle.Control) { c.Status.Ownership = "unknown" }},
		{"pending", "resume", func(c *lifecycle.Control) { c.Status.PendingAction = map[string]any{"kind": "resume"} }},
		{"binding", "pause", func(c *lifecycle.Control) { c.Status.Runtime.SandboxID = "different" }},
		{"protected", "resume", func(c *lifecycle.Control) {
			c.Status.Runtime.State = "paused"
			c.Status.Holds = []lifecycle.Hold{{ID: "hold", Kind: "coordinated", State: "active", RequestedBy: "other"}}
		}},
		{"paused-snapshot", "snapshot", func(c *lifecycle.Control) {
			c.Status.Runtime.State = "paused"
			c.Status.Holds = []lifecycle.Hold{{ID: "hold", Kind: "manual", State: "active", RequestedBy: "human"}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, c := objects(t)
			test.change(&c)
			if lifecycle.Check(c, p, test.action, time.Now()) == nil {
				t.Fatal("unsafe operation passed")
			}
		})
	}
	p, c := objects(t)
	if err := lifecycle.Check(c, p, "pause", time.Now()); err != nil {
		t.Fatal(err)
	}
	c.Status.Runtime.State = "paused"
	c.Status.Holds = []lifecycle.Hold{{ID: "hold", Kind: "manual", State: "active", RequestedBy: "human"}}
	if err := lifecycle.Check(c, p, "resume", time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestDryRunNoWriteAndChangedRevisionRefusesCreate(t *testing.T) {
	for _, scenario := range []string{"dry-run", "revision", "replacement", "submit", "uncertain", "service-account"} {
		t.Run(scenario, func(t *testing.T) {
			f := testutil.New(t)
			client := f.Client()
			ctx := context.Background()
			if err := client.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			pod, err := client.WorkloadPod(ctx, "workloads", "example", "")
			if err != nil {
				t.Fatal(err)
			}
			before, err := lifecycle.Inspect(ctx, client, pod)
			if err != nil {
				t.Fatal(err)
			}
			op, err := lifecycle.NewOperation(pod, "pause")
			if err != nil {
				t.Fatal(err)
			}
			f.FailCreate = scenario == "uncertain"
			if scenario == "service-account" {
				f.User = "system:serviceaccount:other:bot"
			}
			f.OnCreate = func(dry bool, value map[string]any) error {
				if _, ok := value["status"]; ok {
					t.Fatal("caller supplied status")
				}
				if dry && scenario == "revision" {
					items := f.Resources[lifecycle.API+"/namespaces/workloads/sandboxcontrols?limit=128"].(map[string]any)["items"].([]any)
					items[0].(map[string]any)["status"].(map[string]any)["revision"] = 99
				}
				if dry && scenario == "replacement" {
					f.Resources["/api/v1/namespaces/workloads/pods/example"].(map[string]any)["metadata"].(map[string]any)["uid"] = "replacement"
				}
				return nil
			}
			_, err = lifecycle.Submit(ctx, client, pod, before, op, scenario == "dry-run", true)
			if scenario == "submit" || scenario == "dry-run" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("expected refusal")
			}
			if scenario == "uncertain" && !strings.Contains(err.Error(), "unknown") {
				t.Fatal(err)
			}
			expected := 0
			if scenario == "submit" || scenario == "uncertain" {
				expected = 1
			}
			if f.Creates(false) != expected {
				t.Fatal("unexpected retries/writes", f.Creates(false))
			}
		})
	}
}

func TestMixedProtocolAndMissingNodeControllerFail(t *testing.T) {
	f := testutil.New(t)
	client := f.Client()
	ctx := context.Background()
	client.Connect(ctx)
	pod, err := client.WorkloadPod(ctx, "workloads", "example", "")
	if err != nil {
		t.Fatal(err)
	}
	list := f.Resources["/api/v1/namespaces/straightjacket-runtime/pods?labelSelector=app%3Dsandbox-controller&limit=128"].(map[string]any)
	controller := list["items"].([]any)[0].(map[string]any)
	controller["metadata"].(map[string]any)["annotations"] = map[string]string{testutil.Protocol: "0"}
	if _, err = lifecycle.Inspect(ctx, client, pod); err == nil {
		t.Fatal("mixed protocol accepted")
	}
	controller["metadata"].(map[string]any)["annotations"] = map[string]string{testutil.Protocol: "1"}
	controller["spec"].(map[string]any)["nodeName"] = "different-node"
	if _, err = lifecycle.Inspect(ctx, client, pod); err == nil {
		t.Fatal("wrong node accepted")
	}
}

func TestWaitObservesPromptCompletionWithoutTwoSecondSleep(t *testing.T) {
	fake := testutil.New(t)
	client := fake.Client()
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	pod, _ := objects(t)
	op, _ := lifecycle.NewOperation(pod, "pause")
	op.Metadata.UID = "operation"
	op.Status.Phase = "Pending"
	path := lifecycle.API + "/namespaces/workloads/sandboxoperations/" + op.Metadata.Name
	fake.Resources[path] = op
	reads := 0
	fake.OnRead = func(value string) {
		if value == path {
			reads++
			if reads == 2 {
				op.Status.Phase = "Succeeded"
				fake.Resources[path] = op
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if _, err := lifecycle.Wait(ctx, client, op); err != nil {
		t.Fatal(err)
	}
	if reads != 2 || fake.Creates(false) != 0 {
		t.Fatal("unexpected reads or resubmission")
	}
}

func TestWaitNeverRetriesAndRejectsFailedOrReplacedReceipts(t *testing.T) {
	for _, phase := range []string{"Succeeded", "Failed", "Running", "replaced"} {
		t.Run(phase, func(t *testing.T) {
			f := testutil.New(t)
			client := f.Client()
			ctx := context.Background()
			client.Connect(ctx)
			pod, _ := objects(t)
			op, _ := lifecycle.NewOperation(pod, "pause")
			op.Metadata.UID = "op-uid"
			receipt := op
			receipt.Status.Phase = phase
			if phase == "replaced" {
				receipt.Metadata.UID = "wrong"
				receipt.Status.Phase = "Succeeded"
			}

			f.Resources[lifecycle.API+"/namespaces/workloads/sandboxoperations/"+op.Metadata.Name] = receipt
			wait, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
			defer cancel()
			_, err := lifecycle.Wait(wait, client, op)
			if (err == nil) != (phase == "Succeeded") {
				t.Fatal(phase, err)
			}
			if f.Creates(false) != 0 {
				t.Fatal("wait wrote an operation")
			}
		})
	}
}
