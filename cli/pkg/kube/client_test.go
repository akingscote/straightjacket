package kube_test

import (
	"context"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

func TestConnectionIsExplicitPinnedAndVerified(t *testing.T) {
	f := testutil.New(t)
	c := f.Client()
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	pod, err := c.WorkloadPod(context.Background(), "workloads", "example", "")
	if err != nil || pod.Metadata.UID != testutil.PodUID {
		t.Fatal(pod, err)
	}
	for _, call := range f.Calls {
		hasContext, hasFile := false, false
		for i, arg := range call.Args {
			if arg == "--context" {
				hasContext = call.Args[i+1] == "lab-context"
			}
			if arg == "--kubeconfig" {
				hasFile = call.Args[i+1] == "/private/lab.kubeconfig"
			}
			if arg == "--insecure-skip-tls-verify" {
				t.Fatal("TLS bypass")
			}
		}
		if !hasContext || !hasFile {
			t.Fatal("implicit context")
		}
	}
}

func TestFailClosedOnIdentityAndTargetChanges(t *testing.T) {
	for _, kind := range []string{"uid", "server", "tls", "pod", "runtime", "terminating", "platform"} {
		t.Run(kind, func(t *testing.T) {
			f := testutil.New(t)
			c := f.Client()
			switch kind {
			case "uid":
				c.Cluster.UID = "wrong"
			case "server":
				c.Cluster.Server = "https://other.test"
			case "tls":
				f.Insecure = true
			}
			err := c.Connect(context.Background())
			if kind == "uid" || kind == "server" || kind == "tls" {
				if err == nil {
					t.Fatal("bad cluster accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			pod := f.Resources["/api/v1/namespaces/workloads/pods/example"].(map[string]any)
			expected, ns := "", "workloads"
			switch kind {
			case "pod":
				expected = "old-uid"
			case "runtime":
				pod["spec"].(map[string]any)["runtimeClassName"] = "runc"
			case "terminating":
				pod["metadata"].(map[string]any)["deletionTimestamp"] = "now"
			case "platform":
				ns = "kube-system"
			}
			if _, err = c.WorkloadPod(context.Background(), ns, "example", expected); err == nil {
				t.Fatal("unsafe target accepted")
			}
		})
	}
}

func TestQualifiedTargetCannotConflictWithNamespaceOrBecomeAnOption(t *testing.T) {
	for _, test := range []struct{ pod, ns string }{
		{"example", ""}, {"workloads/example", "other"}, {"--token", "workloads"},
		{"../../pod", "workloads"}, {"workloads/example/extra", ""}, {"example", "kube system"},
		{"a..b", "workloads"}, {"a.-b", "workloads"},
	} {
		if _, _, err := kube.Target(test.pod, test.ns); err == nil {
			t.Fatal(test)
		}
	}
	ns, pod, err := kube.Target("workloads/example", "")
	if err != nil || ns != "workloads" || pod != "example" {
		t.Fatal(ns, pod, err)
	}
}
