package credentials_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/credentials"
)

const deploymentPath = "/apis/apps/v1/namespaces/straightjacket-system/deployments/envoy-gateway"
const servicePath = "/api/v1/namespaces/straightjacket-system/services/credential-gateway"
const bindingPath = "/apis/cilium.io/v2/ciliumnetworkpolicies?limit=128&labelSelector=straightjacket.dev%2Fcredential-route%3Ddefault"

func object(f *testutil.Fake, path string) map[string]any { return f.Resources[path].(map[string]any) }
func pod(f *testutil.Fake) map[string]any {
	return object(f, testutil.CredentialRoute().PodPath())["items"].([]any)[0].(map[string]any)
}
func store(f *testutil.Fake, d credentials.Document) {
	d.Metadata.UID = "old-" + d.Metadata.Name
	d.Metadata.ResourceVersion = "10"
	f.Resources[d.APIPath()] = d
}
func assertNoSecrets(t *testing.T, f *testutil.Fake) {
	t.Helper()
	for _, call := range f.Calls {
		if strings.Contains(strings.Join(call.Args, " "), "/secrets") || slices.Contains(call.Args, "secrets") {
			t.Fatal("requested Secret", call.Args)
		}
	}
}

func TestPrepareIsDryRunAndApplyWritesFiveResources(t *testing.T) {
	f := testutil.CredentialGateway(t)
	client := f.Client()
	plan, err := credentials.Prepare(context.Background(), client, testutil.CredentialRoute())
	if err != nil {
		t.Fatal(err)
	}
	if f.Creates(true) != 5 || f.Creates(false) != 0 {
		t.Fatal("review must only dry-run")
	}
	result, err := credentials.Apply(context.Background(), client, plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Applied) != 5 || result.EnforcementVerified || result.SecretValuesRead || result.Uncertain != "" {
		t.Fatal(result)
	}
	if f.Creates(false) != 5 {
		t.Fatal("unexpected writes")
	}
	assertNoSecrets(t, f)
	// A successful plan cannot be replayed against the new resource versions.
	if _, err = credentials.Apply(context.Background(), client, plan); err == nil {
		t.Fatal("replayed stale plan")
	}
	if f.Creates(false) != 5 {
		t.Fatal("replay wrote again")
	}
}

func TestPreflightRefusesUnsafeOrIncompleteInventories(t *testing.T) {
	for name, change := range map[string]func(*testutil.Fake){
		"system namespace": func(f *testutil.Fake) {
			object(f, "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer")["spec"] = map[string]any{
				"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{
					"name": "installer", "env": []any{map[string]any{"name": "SYSTEM_NAMESPACES", "value": `["workloads"]`}},
				}}}},
			}
		},
		"no restricted PSA": func(f *testutil.Fake) {
			object(f, "/api/v1/namespaces/workloads")["metadata"].(map[string]any)["labels"] = map[string]string{}
		},
		"no pods": func(f *testutil.Fake) { object(f, testutil.CredentialRoute().PodPath())["items"] = []any{} },
		"paginated pods": func(f *testutil.Fake) {
			object(f, testutil.CredentialRoute().PodPath())["metadata"] = map[string]string{"continue": "next"}
		},
		"paginated bindings": func(f *testutil.Fake) { object(f, bindingPath)["metadata"] = map[string]string{"continue": "next"} },
		"wrong runtime":      func(f *testutil.Fake) { pod(f)["spec"].(map[string]any)["runtimeClassName"] = "runc" },
		"host network":       func(f *testutil.Fake) { pod(f)["spec"].(map[string]any)["hostNetwork"] = true },
		"host pid":           func(f *testutil.Fake) { pod(f)["spec"].(map[string]any)["hostPID"] = true },
		"terminating pod":    func(f *testutil.Fake) { pod(f)["metadata"].(map[string]any)["deletionTimestamp"] = "now" },
		"unmatched pod": func(f *testutil.Fake) {
			pod(f)["metadata"].(map[string]any)["labels"] = map[string]string{"app": "other"}
		},
		"missing version":  func(f *testutil.Fake) { delete(pod(f)["metadata"].(map[string]any), "resourceVersion") },
		"missing gateway":  func(f *testutil.Fake) { delete(f.Resources, credentials.GatewayPath) },
		"stale controller": func(f *testutil.Fake) { object(f, deploymentPath)["status"].(map[string]any)["observedGeneration"] = 0 },
		"stale gateway": func(f *testutil.Fake) {
			object(f, credentials.GatewayPath)["metadata"].(map[string]any)["generation"] = 2
		},
		"not programmed": func(f *testutil.Fake) {
			object(f, credentials.GatewayPath)["status"].(map[string]any)["conditions"] = []any{}
		},
		"public service": func(f *testutil.Fake) { object(f, servicePath)["spec"].(map[string]any)["type"] = "LoadBalancer" },
		"external ip": func(f *testutil.Fake) {
			object(f, servicePath)["spec"].(map[string]any)["externalIPs"] = []string{"192.0.2.1"}
		},
		"wrong selector": func(f *testutil.Fake) {
			object(f, servicePath)["spec"].(map[string]any)["selector"] = map[string]string{"app": "other"}
		},
		"wrong listener": func(f *testutil.Fake) {
			object(f, credentials.GatewayPath)["spec"].(map[string]any)["listeners"].([]any)[0].(map[string]any)["port"] = 80
		},
		"old caller scope": func(f *testutil.Fake) {
			object(f, bindingPath)["items"] = []any{map[string]any{"metadata": map[string]string{"name": credentials.Prefix + "-source", "namespace": "previous"}}}
		},
		"foreign resource": func(f *testutil.Fake) {
			d := testutil.CredentialRoute().Documents()[0]
			d.Metadata.Labels = nil
			store(f, d)
		},
		"wrong route owner": func(f *testutil.Fake) {
			d := testutil.CredentialRoute().Documents()[0]
			d.Metadata.Labels[credentials.RouteLabel] = "foreign"
			store(f, d)
		},
		"finalized resource": func(f *testutil.Fake) {
			d := testutil.CredentialRoute().Documents()[0]
			d.Metadata.Finalizers = []string{"custom/finalizer"}
			store(f, d)
		},
		"controller owner": func(f *testutil.Fake) {
			d := testutil.CredentialRoute().Documents()[0]
			d.Metadata.OwnerReferences = append(d.Metadata.OwnerReferences, struct {
				UID  string `json:"uid"`
				Kind string `json:"kind"`
			}{"controller", "Deployment"})
			store(f, d)
		},
		"permission failure": func(f *testutil.Fake) {
			d := testutil.CredentialRoute().Documents()[0]
			f.ReadErrors = map[string]error{d.APIPath(): errors.New("forbidden")}
		},
		"upstream replacement": func(f *testutil.Fake) {
			r := testutil.CredentialRoute()
			r.Upstream = "different.example.test"
			store(f, r.Documents()[0])
		},
		"credential replacement": func(f *testutil.Fake) {
			r := testutil.CredentialRoute()
			r.Secret = "different-key"
			store(f, r.Documents()[1])
		},
		"incomplete active binding": func(f *testutil.Fake) {
			store(f, testutil.CredentialRoute().Documents()[2])
		},
		"missing specification": func(f *testutil.Fake) {
			d := testutil.CredentialRoute().Documents()[0]
			d.Spec = nil
			store(f, d)
		},
		"insecure existing backend": func(f *testutil.Fake) {
			d := testutil.CredentialRoute().Documents()[0]
			d.Spec["tls"].(map[string]any)["insecureSkipVerify"] = true
			store(f, d)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := testutil.CredentialGateway(t)
			change(f)
			if _, err := credentials.Prepare(context.Background(), f.Client(), testutil.CredentialRoute()); err == nil {
				t.Fatal("accepted unsafe inventory")
			}
			if f.Creates(true) != 0 || f.Creates(false) != 0 {
				t.Fatal("preflight failure invoked writes")
			}
			assertNoSecrets(t, f)
		})
	}
}

func TestApplyRechecksIdentityAndAllReviewedVersions(t *testing.T) {
	for name, change := range map[string]func(*testutil.Fake, *credentials.Plan){
		"pod replacement": func(f *testutil.Fake, _ *credentials.Plan) {
			pod(f)["metadata"].(map[string]any)["uid"] = "replacement"
		},
		"pod version": func(f *testutil.Fake, _ *credentials.Plan) {
			pod(f)["metadata"].(map[string]any)["resourceVersion"] = "2"
		},
		"namespace version": func(f *testutil.Fake, _ *credentials.Plan) {
			object(f, "/api/v1/namespaces/workloads")["metadata"].(map[string]any)["resourceVersion"] = "2"
		},
		"gateway replacement": func(f *testutil.Fake, _ *credentials.Plan) {
			object(f, credentials.GatewayPath)["metadata"].(map[string]any)["uid"] = "new"
		},
		"service version": func(f *testutil.Fake, _ *credentials.Plan) {
			object(f, servicePath)["metadata"].(map[string]any)["resourceVersion"] = "2"
		},
		"cluster replacement": func(f *testutil.Fake, _ *credentials.Plan) {
			f.Resources["/api/v1/namespaces/kube-system"] = map[string]any{"metadata": map[string]string{"uid": "other-cluster"}}
		},
		"new resource":    func(f *testutil.Fake, _ *credentials.Plan) { store(f, testutil.CredentialRoute().Documents()[0]) },
		"expired":         func(_ *testutil.Fake, p *credentials.Plan) { p.Created = time.Now().Add(-3 * time.Minute) },
		"tampered render": func(_ *testutil.Fake, p *credentials.Plan) { p.Documents[0].Spec["endpoints"] = []any{} },
	} {
		t.Run(name, func(t *testing.T) {
			f := testutil.CredentialGateway(t)
			client := f.Client()
			plan, err := credentials.Prepare(context.Background(), client, testutil.CredentialRoute())
			if err != nil {
				t.Fatal(err)
			}
			change(f, &plan)
			if _, err = credentials.Apply(context.Background(), client, plan); err == nil {
				t.Fatal("accepted stale plan")
			}
			if f.Creates(false) != 0 {
				t.Fatal("stale plan wrote")
			}
		})
	}
}

func TestExistingResourcesUseVersionedReplace(t *testing.T) {
	f := testutil.CredentialGateway(t)
	for _, d := range testutil.CredentialRoute().Documents() {
		if d.Kind == "Backend" {
			d.Spec["type"] = "Endpoints"
			d.Spec["tls"].(map[string]any)["insecureSkipVerify"] = false
		}
		if d.Kind == "HTTPRouteFilter" {
			ref := d.Spec["credentialInjection"].(map[string]any)["credential"].(map[string]any)["valueRef"].(map[string]any)
			ref["group"], ref["kind"] = "", "Secret"
		}
		store(f, d)
	}
	plan, err := credentials.Prepare(context.Background(), f.Client(), testutil.CredentialRoute())
	if err != nil {
		t.Fatal(err)
	}
	f.OnWrite = func(verb string, dry bool, d map[string]any) error {
		meta := d["metadata"].(map[string]any)
		if verb != "replace" || meta["resourceVersion"] != "10" || meta["uid"] != "old-"+meta["name"].(string) {
			t.Fatal("unversioned replacement", d)
		}
		return nil
	}
	result, err := credentials.Apply(context.Background(), f.Client(), plan)
	if err != nil || len(result.Applied) != 5 {
		t.Fatal(result, err)
	}
	if f.Creates(false) != 0 {
		t.Fatal("created over existing resources")
	}
	assertNoSecrets(t, f)
}

func TestDryRunFailureAndPartialUncertainWritesStopWithoutRetry(t *testing.T) {
	for _, dryFailure := range []bool{true, false} {
		t.Run(map[bool]string{true: "dry-run", false: "apply"}[dryFailure], func(t *testing.T) {
			f := testutil.CredentialGateway(t)
			writes := 0
			f.OnWrite = func(_ string, dry bool, _ map[string]any) error {
				if dry == dryFailure {
					writes++
					if writes == 3 {
						return errors.New("transport disconnected")
					}
				}
				return nil
			}
			plan, err := credentials.Prepare(context.Background(), f.Client(), testutil.CredentialRoute())
			if dryFailure {
				if err == nil || f.Creates(false) != 0 || writes != 3 {
					t.Fatal(err, writes)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				result, err := credentials.Apply(context.Background(), f.Client(), plan)
				if err == nil || len(result.Applied) != 2 || result.Uncertain != plan.Documents[2].Identity() || writes != 3 {
					t.Fatal(result, err, writes)
				}
			}
			assertNoSecrets(t, f)
		})
	}
}
