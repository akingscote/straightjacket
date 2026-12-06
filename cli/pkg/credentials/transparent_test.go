package credentials_test

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/credentials"
)

const clusterPolicies = "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies?limit=256"

func TestTransparentPolicyUsesOriginalTLSOriginAndOnlySecretReferences(t *testing.T) {
	r := testutil.TransparentRoute()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	d := r.Documents()[0]
	if r.URL() != "https://api.example.test/v1/chat" || d.Metadata.Namespace != "" ||
		d.APIPath() != "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/"+credentials.TransparentName {
		t.Fatal(d, r.URL())
	}
	var spec map[string]any
	testutil.JSON(t, d.Spec, &spec)
	egress := spec["egress"].([]any)
	https := egress[1].(map[string]any)
	port := https["toPorts"].([]any)[0].(map[string]any)
	testutil.JSON(t, port["serverNames"], new([]string))
	for key, name := range map[string]string{"terminatingTLS": "lab-proxy-tls", "originatingTLS": "lab-origin-trust"} {
		secret := port[key].(map[string]any)["secret"].(map[string]any)
		if secret["namespace"] != credentials.Namespace || secret["name"] != name {
			t.Fatal(secret)
		}
	}
	http := port["rules"].(map[string]any)["http"].([]any)[0].(map[string]any)
	for _, path := range []string{"/v1/chat", "/v1/chat?stream=true", "/v1/chat/session"} {
		if !regexp.MustCompile(http["path"].(string)).MatchString(path) {
			t.Fatal(path)
		}
	}
	for _, path := range []string{"/v1/chatty", "/v1/models", "/elsewhere/v1/chat"} {
		if regexp.MustCompile(http["path"].(string)).MatchString(path) {
			t.Fatal(path)
		}
	}
	for _, host := range []string{"api.example.test.evil.test", "other.example.test"} {
		if regexp.MustCompile(http["host"].(string)).MatchString(host) {
			t.Fatal(host)
		}
	}
	match := http["headerMatches"].([]any)[0].(map[string]any)
	if match["mismatch"] != "REPLACE" || match["name"] != "authorization" || match["value"] != nil {
		t.Fatal("must not use inline or fallback credentials", match)
	}
	if match["secret"].(map[string]any)["namespace"] != credentials.Namespace {
		t.Fatal(match)
	}
}

func TestTransparentPrepareApplyUsesOnePolicyWithoutTheExplicitGateway(t *testing.T) {
	f := testutil.TransparentCredentials(t)
	client := f.Client()
	plan, err := credentials.Prepare(context.Background(), client, testutil.TransparentRoute())
	if err != nil {
		t.Fatal(err)
	}
	if f.Creates(true) != 1 || f.Creates(false) != 0 {
		t.Fatal("incorrect preview")
	}
	result, err := credentials.Apply(context.Background(), client, plan)
	if err != nil || len(result.Applied) != 1 || f.Creates(false) != 1 {
		t.Fatal(result, err)
	}
	assertNoSecrets(t, f)
	for _, call := range f.Calls {
		if strings.Contains(strings.Join(call.Args, " "), "envoy-gateway") {
			t.Fatal("requires explicit gateway", call)
		}
	}
	if _, err = credentials.Apply(context.Background(), client, plan); err == nil {
		t.Fatal("replayed stale plan")
	}
}

func TestTransparentPreflightRejectsUnsafeDeliveryAndLogConfiguration(t *testing.T) {
	for name, change := range map[string]func(*testutil.Fake){
		"redaction disabled": func(f *testutil.Fake) {
			object(f, credentials.CiliumConfigPath)["data"].(map[string]string)["hubble-redact-enabled"] = "false"
		},
		"inline secret resolution": func(f *testutil.Fake) {
			object(f, credentials.CiliumConfigPath)["data"].(map[string]string)["policy-secrets-only-from-secrets-namespace"] = "false"
		},
		"header exposure": func(f *testutil.Fake) {
			object(f, credentials.CiliumConfigPath)["data"].(map[string]string)["hubble-redact-http-headers-allow"] = "authorization"
		},
		"unrolled config": func(f *testutil.Fake) {
			object(f, credentials.CiliumConfigPath)["metadata"].(map[string]any)["resourceVersion"] = "2"
		},
		"partial rollout": func(f *testutil.Fake) {
			object(f, "/apis/apps/v1/namespaces/kube-system/daemonsets/cilium")["status"].(map[string]any)["updatedNumberScheduled"] = 1
		},
		"body capture": func(f *testutil.Fake) {
			pod(f)["metadata"].(map[string]any)["labels"].(map[string]string)["straightjacket.dev/body-capture"] = "active"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := testutil.TransparentCredentials(t)
			change(f)
			if _, err := credentials.Prepare(context.Background(), f.Client(), testutil.TransparentRoute()); err == nil {
				t.Fatal("unsafe preflight passed")
			}
			if f.Creates(true) != 0 || f.Creates(false) != 0 {
				t.Fatal("unsafe preflight wrote")
			}
			assertNoSecrets(t, f)
		})
	}
}

func policyWithEgress(field string, egress []any) map[string]any {
	return map[string]any{
		"metadata": map[string]any{"name": "existing", "uid": "policy-uid", "resourceVersion": "1"},
		"spec":     map[string]any{"endpointSelector": map[string]any{}, field: egress},
	}
}

func TestTransparentPolicyConflictReviewFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name, field, host, port string
		allowed                 bool
	}{
		{"same origin", "egress", "^api\\.example\\.test(:443)?$", "443", false},
		{"any origin", "egress", "", "443", false},
		{"deny origin", "egressDeny", "", "443", false},
		{"disjoint inspected origin", "egress", "^other\\.example\\.test(:443)?$", "443", true},
		{"dns only", "egress", "", "53", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testutil.TransparentCredentials(t)
			entry := policyWithEgress(tc.field, []any{map[string]any{"toPorts": []any{map[string]any{
				"ports": []any{map[string]any{"port": tc.port, "protocol": "TCP"}},
				"rules": map[string]any{"http": []any{map[string]any{"host": tc.host}}},
			}}}})
			object(f, clusterPolicies)["items"] = []any{entry}
			_, err := credentials.Prepare(context.Background(), f.Client(), testutil.TransparentRoute())
			if (err == nil) != tc.allowed {
				t.Fatal(err)
			}
		})
	}
	t.Run("L3 allow", func(t *testing.T) {
		f := testutil.TransparentCredentials(t)
		object(f, clusterPolicies)["items"] = []any{policyWithEgress("egress", []any{map[string]any{"toEntities": []any{"world"}}})}
		if _, err := credentials.Prepare(context.Background(), f.Client(), testutil.TransparentRoute()); err == nil {
			t.Fatal("broad allow accepted")
		}
	})
}

func TestNativeNetworkPolicyCannotBypassTransparentInjection(t *testing.T) {
	f := testutil.TransparentCredentials(t)
	f.Resources["/apis/networking.k8s.io/v1/namespaces/workloads/networkpolicies?limit=256"] = map[string]any{
		"items": []any{map[string]any{
			"metadata": map[string]string{"name": "bypass", "namespace": "workloads", "uid": "native-uid", "resourceVersion": "1"},
			"spec":     map[string]any{"podSelector": map[string]any{}, "egress": []any{map[string]any{"ports": []any{map[string]any{"port": 443}}}}},
		}},
	}
	if _, err := credentials.Prepare(context.Background(), f.Client(), testutil.TransparentRoute()); err == nil {
		t.Fatal("native TCP/443 allow bypassed credential policy")
	}
}

func TestTransparentApplyRejectsPolicyDriftAndBindingRetargeting(t *testing.T) {
	f := testutil.TransparentCredentials(t)
	client := f.Client()
	plan, err := credentials.Prepare(context.Background(), client, testutil.TransparentRoute())
	if err != nil {
		t.Fatal(err)
	}
	object(f, clusterPolicies)["items"] = []any{policyWithEgress("egress", []any{map[string]any{"toEntities": []any{"world"}}})}
	if _, err = credentials.Apply(context.Background(), client, plan); err == nil || f.Creates(false) != 0 {
		t.Fatal("policy drift accepted", err)
	}
	f = testutil.TransparentCredentials(t)
	r := testutil.TransparentRoute()
	r.Secret = "different-key"
	store(f, r.Documents()[0])
	if _, err = credentials.Prepare(context.Background(), f.Client(), testutil.TransparentRoute()); err == nil {
		t.Fatal("retargeted credential binding")
	}
}
