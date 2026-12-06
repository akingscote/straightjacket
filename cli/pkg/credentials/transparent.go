package credentials

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

const TransparentName = "sj-credential-transparent-default"
const RedactionRevision = "straightjacket.dev/hubble-redaction-revision"
const CiliumConfigPath = "/api/v1/namespaces/kube-system/configmaps/cilium-config"

func (r Route) transparentDocument() Document {
	labels := map[string]string{"k8s:io.kubernetes.pod.namespace": r.CallerNamespace}
	for key, value := range r.Labels {
		labels["k8s:"+key] = value
	}
	path := regexp.QuoteMeta(strings.TrimRight(r.Path, "/"))
	if path == "" {
		path = "/.*"
	} else {
		path += "(/.*)?"
	}
	rules := []any{}
	for _, method := range r.Methods {
		rules = append(rules, object{
			"host": "^" + regexp.QuoteMeta(r.Upstream) + "(:443)?$",
			"path": "^" + path + "(\\?.*)?$", "method": "^" + method + "$",
			"headerMatches": []any{object{
				"name": strings.ToLower(r.Header), "mismatch": "REPLACE",
				"secret": object{"namespace": Namespace, "name": r.Secret},
			}},
		})
	}
	return Document{
		APIVersion: "cilium.io/v2", Kind: "CiliumClusterwideNetworkPolicy",
		Metadata: kube.Metadata{Name: TransparentName, Labels: map[string]string{
			Manager: "sj-cli", RouteLabel: "transparent-default",
		}, Annotations: map[string]string{
			"straightjacket.dev/credential-scope": "transparent; exact caller, TLS origin and HTTP path; no inline credentials",
		}},
		Spec: object{"endpointSelector": object{"matchLabels": labels}, "egress": []any{
			object{
				"toEndpoints": []any{object{"matchLabels": map[string]string{
					"k8s:io.kubernetes.pod.namespace": "kube-system", "k8s:k8s-app": "kube-dns",
				}}},
				"toPorts": []any{object{
					"ports": []any{object{"port": "53", "protocol": "UDP"}, object{"port": "53", "protocol": "TCP"}},
					"rules": object{"dns": []any{object{"matchName": r.Upstream}}},
				}},
			},
			object{
				"toFQDNs": []any{object{"matchName": r.Upstream}},
				"toPorts": []any{object{
					"ports":          []any{object{"port": "443", "protocol": "TCP"}},
					"serverNames":    []string{r.Upstream},
					"terminatingTLS": object{"secret": object{"namespace": Namespace, "name": r.TLSSecret}},
					"originatingTLS": object{"secret": object{"namespace": Namespace, "name": "lab-origin-trust"}},
					"rules":          object{"http": rules},
				}},
			},
		}},
	}
}

// TransparentReady requires SDS (not inline secret resolution) and a completed
// reviewed redaction rollout: Cilium logs HTTP headers after rewriting them.
func TransparentReady(ctx context.Context, c *kube.Client, r Route) (map[string]Version, error) {
	if err := c.CheckIdentity(ctx); err != nil {
		return nil, err
	}
	var config struct {
		Metadata kube.Metadata     `json:"metadata"`
		Data     map[string]string `json:"data"`
	}
	if err := c.Read(ctx, CiliumConfigPath, &config); err != nil {
		return nil, err
	}
	if err := checkMetadata(config.Metadata, "cilium-config", "kube-system"); err != nil {
		return nil, err
	}
	for key, expected := range map[string]string{
		"enable-l7-proxy": "true", "enable-policy-secrets-sync": "true",
		"policy-secrets-only-from-secrets-namespace": "true",
		"policy-secrets-namespace":                   "cilium-secrets", "envoy-secrets-namespace": "cilium-secrets",
		"hubble-redact-enabled": "true", "hubble-redact-http-urlquery": "true",
		"hubble-redact-http-userinfo":      "true",
		"hubble-redact-http-headers-allow": "traceparent,tracestate",
	} {
		if config.Data[key] != expected {
			return nil, fmt.Errorf("transparent credentials require %s=%s; enable the reviewed safe Hubble redaction profile and SDS configuration first", key, expected)
		}
	}
	if config.Data["hubble-redact-http-headers-deny"] != "" ||
		strings.EqualFold(r.Header, "traceparent") || strings.EqualFold(r.Header, "tracestate") {
		return nil, errors.New("the injected header must be excluded from the safe Hubble header allowlist")
	}
	versions := map[string]Version{"ConfigMap/cilium-config": version(config.Metadata)}
	for name, image := range map[string]string{
		"cilium":       "quay.io/cilium/cilium:v1.20.4@sha256:20fe92e4c86641233a450098c158d2d29085f3419931ab6bf681d2485dedf16e",
		"cilium-envoy": "quay.io/cilium/cilium-envoy:v1.39.5-1792733054-8c73b2816bc8239e27f1fd53b271884688137459@sha256:547ab45f6092f681d9f54f3be9fa8fb1e705c9c5dc2df388efe3a52aa6965629",
	} {
		var daemon struct {
			Metadata kube.Metadata `json:"metadata"`
			Spec     struct {
				Template struct {
					Metadata kube.Metadata `json:"metadata"`
					Spec     struct {
						Containers []struct{ Name, Image string } `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
			Status struct {
				ObservedGeneration int64 `json:"observedGeneration"`
				Desired            int   `json:"desiredNumberScheduled"`
				Updated            int   `json:"updatedNumberScheduled"`
				Ready              int   `json:"numberReady"`
				Available          int   `json:"numberAvailable"`
				Unavailable        int   `json:"numberUnavailable"`
			} `json:"status"`
		}
		if err := c.Read(ctx, "/apis/apps/v1/namespaces/kube-system/daemonsets/"+name, &daemon); err != nil {
			return nil, err
		}
		if err := checkMetadata(daemon.Metadata, name, "kube-system"); err != nil {
			return nil, err
		}
		s := daemon.Status
		if daemon.Metadata.Generation < 1 || s.ObservedGeneration != daemon.Metadata.Generation ||
			s.Desired < 1 || s.Ready != s.Desired || s.Updated != s.Desired ||
			s.Available != s.Desired || s.Unavailable != 0 {
			return nil, fmt.Errorf("%s rollout is not fully ready", name)
		}
		if len(daemon.Spec.Template.Spec.Containers) != 1 || daemon.Spec.Template.Spec.Containers[0].Image != image {
			return nil, fmt.Errorf("%s must use the reviewed pinned image for Secret-backed header injection", name)
		}
		if name == "cilium" && daemon.Spec.Template.Metadata.Annotations[RedactionRevision] != config.Metadata.ResourceVersion {
			return nil, errors.New("complete the reviewed Hubble redaction rollout before enabling transparent credentials")
		}
		versions["DaemonSet/"+name] = version(daemon.Metadata)
	}
	return versions, nil
}

// Unknown selector terms are conservatively overlapping. Only contradictions
// with the binding's fixed caller labels can exempt an existing policy.
func selectorOverlaps(selector object, labels map[string]string) bool {
	match, _ := selector["matchLabels"].(map[string]any)
	normalize := func(key string) string { return strings.TrimPrefix(key, "k8s:") }
	for key, value := range match {
		if known, ok := labels[normalize(key)]; ok && value != known {
			return false
		}
	}
	expressions, _ := selector["matchExpressions"].([]any)
	for _, raw := range expressions {
		expression, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		key, _ := expression["key"].(string)
		value, known := labels[normalize(key)]
		if !known {
			continue
		}
		values, _ := expression["values"].([]any)
		contains := false
		for _, candidate := range values {
			contains = contains || candidate == value
		}
		switch expression["operator"] {
		case "DoesNotExist":
			return false
		case "In":
			if !contains {
				return false
			}
		case "NotIn":
			if contains {
				return false
			}
		}
	}
	return true
}

func tcp443(port object) bool {
	if protocol, _ := port["protocol"].(string); protocol != "" && protocol != "TCP" && protocol != "ANY" {
		return false
	}
	value, _ := port["port"].(string)
	start, err := strconv.Atoi(value)
	if err != nil {
		return true
	}
	end := start
	if raw, ok := port["endPort"]; ok {
		n, ok := raw.(float64)
		if !ok {
			return true
		}
		end = int(n)
	}
	return start <= 443 && end >= 443
}

func permitsHost(rule object, host string) bool {
	pattern, _ := rule["host"].(string)
	if pattern == "" {
		return true
	}
	expression, err := regexp.Compile("^(?:" + pattern + ")$")
	return err != nil || expression.MatchString(host) || expression.MatchString(host+":443")
}

func transparentPolicyInventory(ctx context.Context, c *kube.Client, r Route, snapshot *Snapshot) error {
	labels := map[string]string{"io.kubernetes.pod.namespace": r.CallerNamespace}
	for k, v := range r.Labels {
		labels[k] = v
	}
	for _, resource := range []string{"ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies"} {
		var policies struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []struct {
				Metadata kube.Metadata `json:"metadata"`
				Spec     object        `json:"spec"`
				Specs    []object      `json:"specs"`
			} `json:"items"`
		}
		if err := c.Read(ctx, "/apis/cilium.io/v2/"+resource+"?limit=256", &policies); err != nil {
			return err
		}
		if policies.Metadata.Continue != "" || len(policies.Items) > 256 {
			return errors.New("policy inventory exceeds the bounded transparent credential review")
		}
		for _, policy := range policies.Items {
			if err := checkMetadata(policy.Metadata, policy.Metadata.Name, policy.Metadata.Namespace); err != nil {
				return err
			}
			snapshot.Platform[resource+"/"+policy.Metadata.Namespace+"/"+policy.Metadata.Name] = version(policy.Metadata)
			if resource == "ciliumclusterwidenetworkpolicies" && policy.Metadata.Name == TransparentName {
				continue
			}
			if resource == "ciliumnetworkpolicies" && policy.Metadata.Namespace != r.CallerNamespace {
				continue
			}
			specs := policy.Specs
			if policy.Spec != nil {
				specs = append(specs, policy.Spec)
			}
			if len(specs) == 0 {
				return errors.New("policy has no reviewable specification")
			}
			for _, spec := range specs {
				selector, ok := spec["endpointSelector"].(map[string]any)
				if !ok || !selectorOverlaps(selector, labels) {
					if !ok {
						return errors.New("policy selector is not reviewable")
					}
					continue
				}
				for _, field := range []string{"egress", "egressDeny"} {
					egress, _ := spec[field].([]any)
					for _, raw := range egress {
						rule, ok := raw.(map[string]any)
						if !ok {
							return errors.New("policy egress rule is not reviewable")
						}
						if len(rule) == 0 {
							continue
						}
						ports, _ := rule["toPorts"].([]any)
						conflict := len(ports) == 0
						for _, rawPort := range ports {
							port, ok := rawPort.(map[string]any)
							if !ok {
								return errors.New("policy port rule is not reviewable")
							}
							numbers, _ := port["ports"].([]any)
							overlap := len(numbers) == 0
							for _, number := range numbers {
								p, ok := number.(map[string]any)
								overlap = overlap || !ok || tcp443(p)
							}
							if !overlap {
								continue
							}
							l7, _ := port["rules"].(map[string]any)
							http, _ := l7["http"].([]any)
							if field == "egressDeny" || len(http) == 0 {
								conflict = true
							}
							for _, rawHTTP := range http {
								h, ok := rawHTTP.(map[string]any)
								conflict = conflict || !ok || permitsHost(h, r.Upstream)
							}
						}
						if conflict {
							return fmt.Errorf("%s/%s may allow or deny this origin independently of credential injection; review conflicting policies first", resource, policy.Metadata.Name)
						}
					}
				}
			}
		}
	}
	var native struct {
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []struct {
			Metadata kube.Metadata `json:"metadata"`
			Spec     struct {
				PodSelector object `json:"podSelector"`
				Egress      []struct {
					Ports []object `json:"ports"`
				} `json:"egress"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := c.Read(ctx, "/apis/networking.k8s.io/v1/namespaces/"+r.CallerNamespace+"/networkpolicies?limit=256", &native); err != nil {
		return err
	}
	if native.Metadata.Continue != "" || len(native.Items) > 256 {
		return errors.New("native policy inventory exceeds review bound")
	}
	for _, policy := range native.Items {
		if err := checkMetadata(policy.Metadata, policy.Metadata.Name, r.CallerNamespace); err != nil {
			return err
		}
		snapshot.Platform["NetworkPolicy/"+policy.Metadata.Name] = version(policy.Metadata)
		if !selectorOverlaps(policy.Spec.PodSelector, labels) {
			continue
		}
		for _, rule := range policy.Spec.Egress {
			if len(rule.Ports) == 0 {
				return fmt.Errorf("NetworkPolicy/%s permits uninspected egress independently of credential injection", policy.Metadata.Name)
			}
			for _, port := range rule.Ports {
				if number, ok := port["port"].(float64); ok {
					port["port"] = strconv.Itoa(int(number))
				}
				if tcp443(port) {
					return fmt.Errorf("NetworkPolicy/%s may bypass inspected HTTPS; review it first", policy.Metadata.Name)
				}
			}
		}
	}
	return nil
}
