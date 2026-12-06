// Package credentials configures the fixed Envoy Gateway route, never Secret values.
package credentials

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

const Namespace = "straightjacket-system"
const Gateway = "credential-gateway"
const Prefix = "sj-credential-default"
const Manager = "straightjacket.dev/managed-by"
const RouteLabel = "straightjacket.dev/credential-route"
const GatewayPath = "/apis/gateway.networking.k8s.io/v1/namespaces/" + Namespace + "/gateways/" + Gateway

type Route struct {
	Transparent     bool              `json:"transparent,omitempty"`
	TLSSecret       string            `json:"tls_secret,omitempty"`
	CallerNamespace string            `json:"caller_namespace"`
	Labels          map[string]string `json:"caller_labels"`
	Upstream        string            `json:"upstream_host"`
	Path            string            `json:"path_prefix"`
	Methods         []string          `json:"methods"`
	Secret          string            `json:"secret_name"`
	Header          string            `json:"header"`
}

var labelName = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
var headerName = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")
var hostName = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
var pathPrefix = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@/-]*$`)

func ParseLabels(value string) (map[string]string, error) {
	if len(value) == 0 || len(value) > 2048 {
		return nil, errors.New("--selector requires exact key=value labels")
	}
	labels := map[string]string{}
	for _, entry := range strings.Split(value, ",") {
		key, val, ok := strings.Cut(strings.TrimSpace(entry), "=")
		if !ok || key == "" {
			return nil, errors.New("--selector accepts comma-separated key=value labels only")
		}
		if _, exists := labels[key]; exists {
			return nil, errors.New("duplicate caller label")
		}
		labels[key] = val
	}
	return labels, nil
}

func (r Route) Validate() error {
	if r.Transparent && (!kube.ValidNamespace(r.TLSSecret) || r.TLSSecret == r.Secret ||
		r.TLSSecret == "lab-root-ca" || r.TLSSecret == "lab-origin-trust") {
		return errors.New("transparent injection requires a separate platform TLS Secret covering the upstream hostname")
	}
	if !r.Transparent && r.TLSSecret != "" {
		return errors.New("--tls-secret requires --transparent")
	}
	if !kube.ValidNamespace(r.CallerNamespace) || !kube.ValidNamespace(r.Secret) {
		return errors.New("caller namespace and Secret name must be DNS labels")
	}
	for _, name := range []string{"lab-root-ca", "lab-proxy-tls", "lab-origin-trust"} {
		if r.Secret == name {
			return errors.New("PKI Secrets cannot be reused as application credentials")
		}
	}
	if len(r.Labels) == 0 || len(r.Labels) > 32 {
		return errors.New("select 1..32 exact application labels")
	}
	for key, value := range r.Labels {
		parts := strings.Split(key, "/")
		if len(parts) > 2 || !labelName.MatchString(parts[len(parts)-1]) || (value != "" && !labelName.MatchString(value)) ||
			strings.Contains(key, ":") || strings.HasPrefix(key, "io.cilium.") || strings.HasPrefix(key, "io.kubernetes.") ||
			strings.HasPrefix(key, "kubernetes.io/") || strings.HasPrefix(key, "k8s.io/") {
			return fmt.Errorf("invalid or reserved application label %q", key)
		}
		if len(parts) == 2 && (!kube.ValidName(parts[0]) || len(parts[0]) > 253) {
			return errors.New("invalid caller label prefix")
		}
	}
	if len(r.Upstream) > 253 || !hostName.MatchString(r.Upstream) || net.ParseIP(r.Upstream) != nil {
		return errors.New("--upstream requires one exact lowercase DNS hostname, not a URL, wildcard or IP")
	}
	if len(r.Path) > 512 || !pathPrefix.MatchString(r.Path) || strings.Contains(r.Path, "//") {
		return errors.New("--path requires an absolute literal path prefix; no escaping, queries or fragments")
	}
	for _, part := range strings.Split(r.Path, "/") {
		if part == ".." || part == "." {
			return errors.New("path traversal is not allowed")
		}
	}
	if len(r.Methods) == 0 || len(r.Methods) > 6 {
		return errors.New("select 1..6 HTTP methods")
	}
	seen := map[string]bool{}
	for _, method := range r.Methods {
		if !map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}[method] || seen[method] {
			return errors.New("methods must be unique GET,HEAD,POST,PUT,PATCH,DELETE values")
		}
		seen[method] = true
	}
	if len(r.Header) > 64 || !headerName.MatchString(r.Header) {
		return errors.New("--header must be a single HTTP header token")
	}
	if map[string]bool{"host": true, "connection": true, "content-length": true, "transfer-encoding": true,
		"forwarded": true, "x-forwarded-host": true, "x-forwarded-for": true, "te": true, "trailer": true, "upgrade": true,
		"keep-alive": true, "proxy-connection": true}[strings.ToLower(r.Header)] {
		return errors.New("cannot inject into routing or framing headers")
	}
	return nil
}

func (r Route) Selector() string {
	keys := make([]string, 0, len(r.Labels))
	for key := range r.Labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	values := make([]string, 0, len(keys))
	for _, key := range keys {
		values = append(values, key+"="+r.Labels[key])
	}
	return strings.Join(values, ",")
}

type Document struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   kube.Metadata  `json:"metadata"`
	Spec       map[string]any `json:"spec"`
}

func (d Document) Resource() string {
	switch d.Kind {
	case "Backend":
		return "backends.gateway.envoyproxy.io"
	case "HTTPRouteFilter":
		return "httproutefilters.gateway.envoyproxy.io"
	case "HTTPRoute":
		return "httproutes.gateway.networking.k8s.io"
	case "CiliumNetworkPolicy":
		return "ciliumnetworkpolicies.cilium.io"
	case "CiliumClusterwideNetworkPolicy":
		return "ciliumclusterwidenetworkpolicies.cilium.io"
	default:
		panic("internal credential resource kind")
	}
}

func (d Document) Identity() string {
	return d.Kind + "/" + d.Metadata.Namespace + "/" + d.Metadata.Name
}

func (d Document) APIPath() string {
	scope := ""
	if d.Metadata.Namespace != "" {
		scope = "/namespaces/" + d.Metadata.Namespace
	}
	return "/apis/" + d.APIVersion + scope + "/" + strings.Split(d.Resource(), ".")[0] + "/" + d.Metadata.Name
}

func (r Route) URL() string {
	if r.Transparent {
		return "https://" + r.Upstream + r.Path
	}
	return "http://" + Gateway + "." + Namespace + ".svc.cluster.local.:8080" + r.Path
}

func (r Route) PodPath() string {
	return "/api/v1/namespaces/" + r.CallerNamespace + "/pods?limit=128&labelSelector=" + url.QueryEscape(r.Selector())
}

type object = map[string]any

func (r Route) Documents() []Document {
	if r.Transparent {
		return []Document{r.transparentDocument()}
	}
	meta := func(name, ns string) kube.Metadata {
		// Shared with the companion's reviewed five-resource ownership contract.
		return kube.Metadata{Name: name, Namespace: ns, Labels: map[string]string{Manager: "companion", RouteLabel: "default"}}
	}
	annotations := map[string]string{"straightjacket.dev/credential-scope": "exact-host-and-path; secret values not represented",
		"straightjacket.dev/caller-namespace": r.CallerNamespace}
	backend := Document{APIVersion: "gateway.envoyproxy.io/v1alpha1", Kind: "Backend", Metadata: meta(Prefix+"-upstream", Namespace),
		Spec: object{"endpoints": []any{object{"fqdn": object{"hostname": r.Upstream, "port": 443}}},
			"tls": object{"sni": r.Upstream, "wellKnownCACertificates": "System"}}}
	backend.Metadata.Annotations = annotations
	filter := Document{APIVersion: "gateway.envoyproxy.io/v1alpha1", Kind: "HTTPRouteFilter", Metadata: meta(Prefix+"-inject", Namespace),
		Spec: object{"credentialInjection": object{"overwrite": true, "header": r.Header,
			"credential": object{"valueRef": object{"name": r.Secret}}}}}
	rules := []any{}
	for _, method := range r.Methods {
		rules = append(rules, object{
			"matches": []any{object{"path": object{"type": "PathPrefix", "value": r.Path}, "method": method}},
			"filters": []any{
				object{"type": "URLRewrite", "urlRewrite": object{"hostname": r.Upstream}},
				object{"type": "ExtensionRef", "extensionRef": object{"group": "gateway.envoyproxy.io", "kind": "HTTPRouteFilter", "name": Prefix + "-inject"}},
			},
			"backendRefs": []any{object{"group": "gateway.envoyproxy.io", "kind": "Backend", "name": Prefix + "-upstream"}},
		})
	}
	route := Document{APIVersion: "gateway.networking.k8s.io/v1", Kind: "HTTPRoute", Metadata: meta(Prefix, Namespace),
		Spec: object{"parentRefs": []any{object{"name": Gateway, "sectionName": "credential-http"}}, "rules": rules}}
	route.Metadata.Annotations = annotations
	podLabels := map[string]string{}
	for key, value := range r.Labels {
		podLabels["k8s:"+key] = value
	}
	callerLabels := map[string]string{"k8s:io.kubernetes.pod.namespace": r.CallerNamespace}
	for key, value := range podLabels {
		callerLabels[key] = value
	}
	ports := func(port string) []any { return []any{object{"ports": []any{object{"port": port, "protocol": "TCP"}}}} }
	peer := func(labels map[string]string) []any { return []any{object{"matchLabels": labels}} }
	dns := func(names ...string) object {
		matches := []any{}
		for _, name := range names {
			matches = append(matches, object{"matchName": name})
		}
		return object{
			"toEndpoints": peer(map[string]string{"k8s:io.kubernetes.pod.namespace": "kube-system", "k8s:k8s-app": "kube-dns"}),
			"toPorts": []any{object{"ports": []any{object{"port": "53", "protocol": "UDP"}, object{"port": "53", "protocol": "TCP"}},
				"rules": object{"dns": matches}}},
		}
	}
	source := Document{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy", Metadata: meta(Prefix+"-source", r.CallerNamespace),
		Spec: object{"endpointSelector": object{"matchLabels": podLabels}, "egress": []any{
			object{"toEndpoints": peer(map[string]string{"k8s:io.kubernetes.pod.namespace": Namespace,
				"k8s:gateway.envoyproxy.io/owning-gateway-name": Gateway}), "toPorts": ports("8080")},
			dns(Gateway + "." + Namespace + ".svc.cluster.local"),
		}}}
	gateway := Document{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy", Metadata: meta(Prefix+"-gateway", Namespace),
		Spec: object{"endpointSelector": object{"matchLabels": map[string]string{
			"k8s:gateway.envoyproxy.io/owning-gateway-name": Gateway, "k8s:gateway.envoyproxy.io/owning-gateway-namespace": Namespace}},
			"ingress": []any{object{"fromEndpoints": peer(callerLabels), "toPorts": ports("8080")}},
			"egress": []any{dns(r.Upstream, "envoy-gateway."+Namespace+".svc.cluster.local"),
				object{"toEndpoints": peer(map[string]string{"k8s:io.kubernetes.pod.namespace": Namespace,
					"k8s:control-plane": "envoy-gateway"}), "toPorts": ports("18000")},
				object{"toFQDNs": []any{object{"matchName": r.Upstream}}, "toPorts": ports("443")},
			}}}
	return []Document{backend, filter, route, source, gateway}
}
