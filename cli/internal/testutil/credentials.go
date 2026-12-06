package testutil

import (
	"testing"

	"github.com/akingscote/straightjacket/cli/pkg/credentials"
)

func CredentialRoute() credentials.Route {
	return credentials.Route{
		CallerNamespace: "workloads", Labels: map[string]string{"app": "worker"},
		Upstream: "api.example.test", Path: "/v1/chat", Methods: []string{"POST"},
		Secret: "provider-key", Header: "Authorization",
	}
}

func TransparentRoute() credentials.Route {
	r := CredentialRoute()
	r.Transparent, r.TLSSecret = true, "lab-proxy-tls"
	return r
}

func TransparentCredentials(t *testing.T) *Fake {
	t.Helper()
	f := CredentialGateway(t)
	meta := func(name string) map[string]any {
		return map[string]any{"name": name, "namespace": "kube-system", "uid": name + "-uid", "resourceVersion": "1", "generation": 1}
	}
	f.Resources[credentials.CiliumConfigPath] = map[string]any{
		"metadata": meta("cilium-config"),
		"data": map[string]string{
			"enable-l7-proxy": "true", "enable-policy-secrets-sync": "true",
			"policy-secrets-only-from-secrets-namespace": "true",
			"policy-secrets-namespace":                   "cilium-secrets", "envoy-secrets-namespace": "cilium-secrets",
			"hubble-redact-enabled": "true", "hubble-redact-http-urlquery": "true",
			"hubble-redact-http-userinfo": "true", "hubble-redact-http-headers-allow": "traceparent,tracestate",
		},
	}
	for name, image := range map[string]string{
		"cilium":       "quay.io/cilium/cilium:v1.20.4@sha256:20fe92e4c86641233a450098c158d2d29085f3419931ab6bf681d2485dedf16e",
		"cilium-envoy": "quay.io/cilium/cilium-envoy:v1.39.5-1792733054-8c73b2816bc8239e27f1fd53b271884688137459@sha256:547ab45f6092f681d9f54f3be9fa8fb1e705c9c5dc2df388efe3a52aa6965629",
	} {
		f.Resources["/apis/apps/v1/namespaces/kube-system/daemonsets/"+name] = map[string]any{
			"metadata": meta(name),
			"spec": map[string]any{"template": map[string]any{
				"metadata": map[string]any{"annotations": map[string]string{credentials.RedactionRevision: "1"}},
				"spec":     map[string]any{"containers": []any{map[string]string{"name": name, "image": image}}},
			}},
			"status": map[string]any{"observedGeneration": 1, "desiredNumberScheduled": 2, "updatedNumberScheduled": 2, "numberReady": 2, "numberAvailable": 2},
		}
	}
	for _, resource := range []string{"ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies"} {
		f.Resources["/apis/cilium.io/v2/"+resource+"?limit=256"] = map[string]any{"items": []any{}}
	}
	delete(f.Resources, credentials.GatewayPath)
	f.Resources["/apis/networking.k8s.io/v1/namespaces/workloads/networkpolicies?limit=256"] = map[string]any{"items": []any{}}
	return f
}
func CredentialGateway(t *testing.T) *Fake {
	t.Helper()
	f := New(t)
	meta := func(name, ns string) map[string]any {
		return map[string]any{"name": name, "namespace": ns, "uid": name + "-uid", "resourceVersion": "1", "generation": 1}
	}
	ns := meta("workloads", "")
	ns["labels"] = map[string]string{"pod-security.kubernetes.io/enforce": "restricted"}
	f.Resources["/api/v1/namespaces/workloads"] = map[string]any{"metadata": ns}
	pod := Pod()
	pod["metadata"].(map[string]any)["resourceVersion"] = "1"
	pod["metadata"].(map[string]any)["labels"] = map[string]string{"app": "worker"}
	f.Resources[CredentialRoute().PodPath()] = map[string]any{"items": []any{pod}}
	f.Resources["/apis/cilium.io/v2/ciliumnetworkpolicies?limit=128&labelSelector=straightjacket.dev%2Fcredential-route%3Ddefault"] = map[string]any{"items": []any{}}
	f.Resources["/apis/apps/v1/namespaces/straightjacket-system/deployments/envoy-gateway"] = map[string]any{
		"metadata": meta("envoy-gateway", credentials.Namespace),
		"spec":     map[string]any{"replicas": 1},
		"status":   map[string]any{"observedGeneration": 1, "readyReplicas": 1, "availableReplicas": 1, "updatedReplicas": 1},
	}
	f.Resources[credentials.GatewayPath] = map[string]any{
		"metadata": meta(credentials.Gateway, credentials.Namespace),
		"spec": map[string]any{"gatewayClassName": "sj-credential", "listeners": []any{
			map[string]any{"name": "credential-http", "protocol": "HTTP", "port": 8080,
				"allowedRoutes": map[string]any{"namespaces": map[string]any{"from": "Same"}}},
		}},
		"status": map[string]any{"conditions": []any{
			map[string]any{"type": "Accepted", "status": "True", "observedGeneration": 1},
			map[string]any{"type": "Programmed", "status": "True", "observedGeneration": 1},
		}},
	}
	f.Resources["/api/v1/namespaces/straightjacket-system/services/credential-gateway"] = map[string]any{
		"metadata": meta(credentials.Gateway, credentials.Namespace),
		"spec": map[string]any{"type": "ClusterIP", "clusterIP": "10.0.0.20",
			"selector": map[string]string{
				"gateway.envoyproxy.io/owning-gateway-name":      credentials.Gateway,
				"gateway.envoyproxy.io/owning-gateway-namespace": credentials.Namespace,
			},
			"ports": []any{map[string]any{"port": 8080, "protocol": "TCP", "targetPort": 8080}},
		},
	}
	return f
}
