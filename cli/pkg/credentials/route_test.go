package credentials_test

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/akingscote/straightjacket/cli/internal/testutil"
	"github.com/akingscote/straightjacket/cli/pkg/credentials"
)

func TestRouteRejectsAmbiguousOrUnsafeScope(t *testing.T) {
	for name, change := range map[string]func(*credentials.Route){
		"empty labels":         func(r *credentials.Route) { r.Labels = nil },
		"internal alias":       func(r *credentials.Route) { r.Labels = map[string]string{"k8s:app": "worker"} },
		"internal label":       func(r *credentials.Route) { r.Labels = map[string]string{"io.kubernetes.pod.namespace": "workloads"} },
		"invalid label prefix": func(r *credentials.Route) { r.Labels = map[string]string{"bad..prefix/app": "worker"} },
		"selector expression":  func(r *credentials.Route) { r.Labels = map[string]string{"app": "in (worker)"} },
		"wildcard":             func(r *credentials.Route) { r.Upstream = "*.example.test" },
		"url":                  func(r *credentials.Route) { r.Upstream = "https://api.example.test" },
		"ip":                   func(r *credentials.Route) { r.Upstream = "127.0.0.1" },
		"upper host":           func(r *credentials.Route) { r.Upstream = "API.example.test" },
		"path traversal":       func(r *credentials.Route) { r.Path = "/v1/../admin" },
		"encoded path":         func(r *credentials.Route) { r.Path = "/v1/%2e%2e" },
		"dot path":             func(r *credentials.Route) { r.Path = "/v1/./admin" },
		"ambiguous slash":      func(r *credentials.Route) { r.Path = "/v1//admin" },
		"query":                func(r *credentials.Route) { r.Path = "/v1/?key=value" },
		"duplicate methods":    func(r *credentials.Route) { r.Methods = []string{"POST", "POST"} },
		"tunnel":               func(r *credentials.Route) { r.Methods = []string{"CONNECT"} },
		"header injection":     func(r *credentials.Route) { r.Header = "Authorization\r\nHost" },
		"routing header":       func(r *credentials.Route) { r.Header = "hOsT" },
		"framing header":       func(r *credentials.Route) { r.Header = "TE" },
		"pki secret":           func(r *credentials.Route) { r.Secret = "lab-proxy-tls" },
		"secret path":          func(r *credentials.Route) { r.Secret = "../provider-key" },
	} {
		t.Run(name, func(t *testing.T) {
			route := testutil.CredentialRoute()
			change(&route)
			if route.Validate() == nil {
				t.Fatal("accepted unsafe route")
			}
		})
	}
}

func TestLabelsAreExactAndPreserveEmptyValues(t *testing.T) {
	labels, err := credentials.ParseLabels("straightjacket.dev/library-bundle=agent-swarm,app=")
	if err != nil {
		t.Fatal(err)
	}
	route := testutil.CredentialRoute()
	route.Labels = labels
	if err = route.Validate(); err != nil {
		t.Fatal(err)
	}
	if route.Selector() != "app=,straightjacket.dev/library-bundle=agent-swarm" {
		t.Fatal(route.Selector())
	}
	for _, input := range []string{"", "app=worker,app=other", "app", "app in (worker)"} {
		if _, err = credentials.ParseLabels(input); err == nil {
			t.Fatal(input)
		}
	}
}

func TestManifestsMatchSharedCompanionContract(t *testing.T) {
	data, err := os.ReadFile("testdata/route.json")
	if err != nil {
		t.Fatal(err)
	}
	var expected any
	if err = json.Unmarshal(data, &expected); err != nil {
		t.Fatal(err)
	}
	var actual any
	testutil.JSON(t, testutil.CredentialRoute().Documents(), &actual)
	if !reflect.DeepEqual(actual, expected) {
		t.Fatal("credential manifests differ from shared contract")
	}
}
