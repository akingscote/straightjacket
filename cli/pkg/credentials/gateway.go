package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

type Version struct {
	UID             string `json:"uid"`
	ResourceVersion string `json:"resourceVersion"`
}

func version(meta kube.Metadata) Version { return Version{meta.UID, meta.ResourceVersion} }

func checkMetadata(meta kube.Metadata, name, namespace string) error {
	if meta.Name != name || meta.Namespace != namespace || meta.UID == "" ||
		meta.ResourceVersion == "" || meta.DeletionTimestamp != "" {
		return fmt.Errorf("%s/%s identity is missing, replaced or terminating", namespace, name)
	}
	return nil
}

// Ready inspects fixed platform objects, not Secret metadata or values.
func Ready(ctx context.Context, c *kube.Client) (map[string]Version, error) {
	if err := c.CheckIdentity(ctx); err != nil {
		return nil, err
	}
	var deployment struct {
		Metadata kube.Metadata `json:"metadata"`
		Spec     struct {
			Replicas *int `json:"replicas"`
		} `json:"spec"`
		Status struct {
			ObservedGeneration int64 `json:"observedGeneration"`
			Ready              int   `json:"readyReplicas"`
			Available          int   `json:"availableReplicas"`
			Updated            int   `json:"updatedReplicas"`
			Unavailable        int   `json:"unavailableReplicas"`
		} `json:"status"`
	}
	if err := c.Read(ctx, "/apis/apps/v1/namespaces/"+Namespace+"/deployments/envoy-gateway", &deployment); err != nil {
		return nil, fmt.Errorf("optional Envoy Gateway is unavailable; deploy it through reviewed Pulumi first: %w", err)
	}
	if err := checkMetadata(deployment.Metadata, "envoy-gateway", Namespace); err != nil {
		return nil, err
	}
	desired := 1
	if deployment.Spec.Replicas != nil {
		desired = *deployment.Spec.Replicas
	}
	s := deployment.Status
	if deployment.Metadata.Generation < 1 || desired < 1 || s.ObservedGeneration < deployment.Metadata.Generation ||
		s.Ready != desired || s.Available != desired || s.Updated != desired || s.Unavailable != 0 {
		return nil, errors.New("Envoy Gateway controller rollout is incomplete")
	}
	var gateway struct {
		Metadata kube.Metadata `json:"metadata"`
		Spec     struct {
			Class     string `json:"gatewayClassName"`
			Listeners []struct {
				Name          string `json:"name"`
				Protocol      string `json:"protocol"`
				Port          int    `json:"port"`
				AllowedRoutes struct {
					Namespaces struct {
						From string `json:"from"`
					} `json:"namespaces"`
				} `json:"allowedRoutes"`
			} `json:"listeners"`
		} `json:"spec"`
		Status struct {
			Conditions []struct {
				Type               string `json:"type"`
				Status             string `json:"status"`
				ObservedGeneration int64  `json:"observedGeneration"`
			} `json:"conditions"`
		} `json:"status"`
	}
	if err := c.Read(ctx, GatewayPath, &gateway); err != nil {
		return nil, err
	}
	if err := checkMetadata(gateway.Metadata, Gateway, Namespace); err != nil {
		return nil, err
	}
	if gateway.Metadata.Generation < 1 || gateway.Spec.Class != "sj-credential" || len(gateway.Spec.Listeners) != 1 {
		return nil, errors.New("credential Gateway differs from the fixed platform listener")
	}
	listener := gateway.Spec.Listeners[0]
	if listener.Name != "credential-http" || listener.Protocol != "HTTP" || listener.Port != 8080 ||
		listener.AllowedRoutes.Namespaces.From != "Same" {
		return nil, errors.New("credential Gateway listener is not the reviewed private HTTP/8080 configuration")
	}
	conditions := map[string]bool{}
	for _, condition := range gateway.Status.Conditions {
		conditions[condition.Type] = condition.Status == "True" && condition.ObservedGeneration >= gateway.Metadata.Generation
	}
	if !conditions["Accepted"] || !conditions["Programmed"] {
		return nil, errors.New("credential Gateway is not Accepted and Programmed at its current generation")
	}
	var service struct {
		Metadata kube.Metadata `json:"metadata"`
		Spec     struct {
			Type        string            `json:"type"`
			ClusterIP   string            `json:"clusterIP"`
			ExternalIPs []string          `json:"externalIPs"`
			Selector    map[string]string `json:"selector"`
			Ports       []struct {
				Port       int    `json:"port"`
				Protocol   string `json:"protocol"`
				TargetPort any    `json:"targetPort"`
				NodePort   int    `json:"nodePort"`
			} `json:"ports"`
		} `json:"spec"`
	}
	if err := c.Read(ctx, "/api/v1/namespaces/"+Namespace+"/services/"+Gateway, &service); err != nil {
		return nil, err
	}
	if err := checkMetadata(service.Metadata, Gateway, Namespace); err != nil {
		return nil, err
	}
	expected := map[string]string{"gateway.envoyproxy.io/owning-gateway-name": Gateway,
		"gateway.envoyproxy.io/owning-gateway-namespace": Namespace}
	if service.Spec.Type != "ClusterIP" || service.Spec.ClusterIP == "" || service.Spec.ClusterIP == "None" ||
		len(service.Spec.ExternalIPs) != 0 || !reflect.DeepEqual(service.Spec.Selector, expected) || len(service.Spec.Ports) != 1 {
		return nil, errors.New("credential-gateway Service is not the reviewed private alias")
	}
	port := service.Spec.Ports[0]
	if port.Port != 8080 || port.Protocol != "TCP" || port.TargetPort != float64(8080) || port.NodePort != 0 {
		return nil, errors.New("credential-gateway Service must expose only TCP/8080")
	}
	return map[string]Version{
		"Deployment/envoy-gateway":   version(deployment.Metadata),
		"Gateway/credential-gateway": version(gateway.Metadata),
		"Service/credential-gateway": version(service.Metadata),
	}, nil
}

type Snapshot struct {
	Namespace Version            `json:"namespace"`
	Platform  map[string]Version `json:"platform"`
	Pods      map[string]Version `json:"pods"`
	Resources map[string]Version `json:"resources"`
}

type Plan struct {
	Created    time.Time  `json:"created"`
	ClusterUID string     `json:"clusterUID"`
	Server     string     `json:"server"`
	Route      Route      `json:"route"`
	Snapshot   Snapshot   `json:"snapshot"`
	Documents  []Document `json:"documents"`
}

func existing(ctx context.Context, c *kube.Client, desired Document) (*Document, error) {
	var actual Document
	found, err := c.Optional(ctx, desired.Resource(), desired.Metadata.Namespace, desired.Metadata.Name, &actual)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	if err = checkMetadata(actual.Metadata, desired.Metadata.Name, desired.Metadata.Namespace); err != nil {
		return nil, err
	}
	if actual.APIVersion != desired.APIVersion || actual.Kind != desired.Kind ||
		actual.Metadata.Labels[Manager] != desired.Metadata.Labels[Manager] || actual.Metadata.Labels[RouteLabel] != desired.Metadata.Labels[RouteLabel] ||
		len(actual.Metadata.OwnerReferences) != 0 || len(actual.Metadata.Finalizers) != 0 {
		return nil, fmt.Errorf("%s is not an unencumbered owned credential-route resource", desired.Identity())
	}
	return &actual, nil
}

func inventory(ctx context.Context, c *kube.Client, r Route) (Snapshot, []Document, error) {
	snapshot := Snapshot{Pods: map[string]Version{}, Resources: map[string]Version{}}
	if err := r.Validate(); err != nil {
		return snapshot, nil, err
	}
	if err := c.CheckIdentity(ctx); err != nil {
		return snapshot, nil, err
	}
	systems, err := c.SystemNamespaces(ctx)
	if err != nil {
		return snapshot, nil, err
	}
	for _, name := range append(systems, Namespace) {
		if name == r.CallerNamespace {
			return snapshot, nil, errors.New("credential callers cannot be platform namespaces")
		}
	}
	var ns struct {
		Metadata kube.Metadata `json:"metadata"`
	}
	if err = c.Read(ctx, "/api/v1/namespaces/"+r.CallerNamespace, &ns); err != nil {
		return snapshot, nil, err
	}
	if err = checkMetadata(ns.Metadata, r.CallerNamespace, ""); err != nil {
		return snapshot, nil, err
	}
	if ns.Metadata.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		return snapshot, nil, errors.New("caller namespace must enforce restricted Pod Security")
	}
	snapshot.Namespace = version(ns.Metadata)
	var pods struct {
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []kube.Pod `json:"items"`
	}
	if err = c.Read(ctx, r.PodPath(), &pods); err != nil {
		return snapshot, nil, err
	}
	if pods.Metadata.Continue != "" || len(pods.Items) == 0 || len(pods.Items) > 128 {
		return snapshot, nil, errors.New("caller selector must match 1..128 existing gVisor Pods")
	}
	for _, pod := range pods.Items {
		if err = checkMetadata(pod.Metadata, pod.Metadata.Name, r.CallerNamespace); err != nil {
			return snapshot, nil, err
		}
		if !kube.ValidName(pod.Metadata.Name) || pod.Spec.RuntimeClassName != "gvisor" || pod.Spec.HostNetwork ||
			pod.Spec.HostPID || pod.Spec.HostIPC {
			return snapshot, nil, errors.New("caller selector must match gVisor Pods without host namespaces")
		}
		if _, captured := pod.Metadata.Labels["straightjacket.dev/body-capture"]; r.Transparent && captured {
			return snapshot, nil, errors.New("stop full-HTTP body capture before configuring transparent credentials; capture compatibility is not verified")
		}
		for key, value := range r.Labels {
			actual, found := pod.Metadata.Labels[key]
			if !found || actual != value {
				return snapshot, nil, errors.New("caller inventory does not match the reviewed labels")
			}
		}
		if _, duplicate := snapshot.Pods[pod.Metadata.Name]; duplicate {
			return snapshot, nil, errors.New("duplicate caller inventory")
		}
		snapshot.Pods[pod.Metadata.Name] = version(pod.Metadata)
	}
	if r.Transparent {
		snapshot.Platform, err = TransparentReady(ctx, c, r)
	} else {
		snapshot.Platform, err = Ready(ctx, c)
	}
	if err != nil {
		return snapshot, nil, err
	}
	if r.Transparent {
		if err = transparentPolicyInventory(ctx, c, r, &snapshot); err != nil {
			return snapshot, nil, err
		}
	}
	if !r.Transparent {
		var policies struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []Document `json:"items"`
		}
		if err = c.Read(ctx, "/apis/cilium.io/v2/ciliumnetworkpolicies?limit=128&labelSelector=straightjacket.dev%2Fcredential-route%3Ddefault", &policies); err != nil {
			return snapshot, nil, err
		}
		if policies.Metadata.Continue != "" || len(policies.Items) > 128 {
			return snapshot, nil, errors.New("credential binding inventory exceeds its bound")
		}
		for _, policy := range policies.Items {
			if policy.Metadata.Name == Prefix+"-source" && policy.Metadata.Namespace != r.CallerNamespace {
				return snapshot, nil, errors.New("an existing caller binding is in another namespace; remove it through a separate reviewed change first")
			}
		}
	}
	documents := r.Documents()
	for i, document := range documents {
		current, err := existing(ctx, c, document)
		if err != nil {
			return snapshot, nil, err
		}
		if current != nil {
			// A multi-object update must not send an old credential to a new origin.
			if r.Transparent || document.Kind == "Backend" || document.Kind == "HTTPRouteFilter" {
				before, err := bindingSpec(*current)
				if err != nil {
					return snapshot, nil, err
				}
				after, err := bindingSpec(document)
				if err != nil {
					return snapshot, nil, err
				}
				if !bytes.Equal(before, after) {
					return snapshot, nil, fmt.Errorf("%s changes an existing upstream/credential binding; retire the old route through a separate reviewed change first", document.Identity())
				}
			}
			snapshot.Resources[document.Identity()] = version(current.Metadata)
			documents[i].Metadata.UID = current.Metadata.UID
			documents[i].Metadata.ResourceVersion = current.Metadata.ResourceVersion
		}
	}
	if !r.Transparent {
		if _, active := snapshot.Resources[documents[2].Identity()]; active {
			for _, dependency := range documents[:2] {
				if _, present := snapshot.Resources[dependency.Identity()]; !present {
					return snapshot, nil, errors.New("existing HTTPRoute has a missing Backend or credential filter; retire the incomplete binding through a separate reviewed change first")
				}
			}
		}
	}
	return snapshot, documents, nil
}

// Normalize only the defaults in the pinned Envoy extension CRDs.
func bindingSpec(d Document) ([]byte, error) {
	raw, err := json.Marshal(d.Spec)
	if err != nil {
		return nil, err
	}
	var spec map[string]any
	if err = json.Unmarshal(raw, &spec); err != nil {
		return nil, err
	}
	if spec == nil {
		return nil, errors.New("owned credential resource has no specification")
	}
	setDefault := func(m map[string]any, key string, value any) {
		if _, ok := m[key]; !ok {
			m[key] = value
		}
	}
	if d.Kind == "Backend" {
		setDefault(spec, "type", "Endpoints")
		if tls, ok := spec["tls"].(map[string]any); ok {
			setDefault(tls, "insecureSkipVerify", false)
		}
	}
	if injection, ok := spec["credentialInjection"].(map[string]any); ok {
		if credential, ok := injection["credential"].(map[string]any); ok {
			if ref, ok := credential["valueRef"].(map[string]any); ok {
				setDefault(ref, "group", "")
				setDefault(ref, "kind", "Secret")
			}
		}
	}
	return json.Marshal(spec)
}

func write(ctx context.Context, c *kube.Client, d Document, dry bool) error {
	var result Document
	var err error
	if d.Metadata.ResourceVersion != "" {
		err = c.Replace(ctx, d, dry, &result)
	} else {
		err = c.Create(ctx, d, dry, &result)
	}
	if err != nil {
		return err
	}
	if result.Kind != d.Kind || result.APIVersion != d.APIVersion ||
		result.Metadata.Namespace != d.Metadata.Namespace || result.Metadata.Name != d.Metadata.Name {
		return errors.New("resource acknowledgement does not match the requested identity")
	}
	if !dry && (result.Metadata.UID == "" || (d.Metadata.UID != "" && result.Metadata.UID != d.Metadata.UID)) {
		return errors.New("resource write did not retain the expected UID")
	}
	return nil
}

func Prepare(ctx context.Context, c *kube.Client, r Route) (Plan, error) {
	plan := Plan{Created: time.Now(), ClusterUID: c.Cluster.UID, Server: c.Cluster.Server, Route: r}
	var err error
	plan.Snapshot, plan.Documents, err = inventory(ctx, c, r)
	if err != nil {
		return plan, err
	}
	for _, document := range plan.Documents {
		if err = write(ctx, c, document, true); err != nil {
			return plan, fmt.Errorf("dry-run %s: %w", document.Identity(), err)
		}
	}
	return plan, nil
}

type Result struct {
	Applied             []string `json:"applied"`
	Uncertain           string   `json:"uncertain,omitempty"`
	SecretValuesRead    bool     `json:"secret_values_read"`
	EnforcementVerified bool     `json:"enforcement_verified"`
}

func Apply(ctx context.Context, c *kube.Client, plan Plan) (Result, error) {
	result := Result{Applied: []string{}}
	if plan.ClusterUID != c.Cluster.UID || plan.Server != c.Cluster.Server || time.Since(plan.Created) < 0 || time.Since(plan.Created) > 2*time.Minute {
		return result, errors.New("credential route review expired or belongs to a different cluster")
	}
	current, documents, err := inventory(ctx, c, plan.Route)
	if err != nil {
		return result, err
	}
	expectedJSON, err := json.Marshal(plan.Documents)
	if err != nil {
		return result, err
	}
	currentJSON, err := json.Marshal(documents)
	if err != nil {
		return result, err
	}
	if !reflect.DeepEqual(current, plan.Snapshot) || !bytes.Equal(currentJSON, expectedJSON) {
		return result, errors.New("gateway, callers, namespace or owned resources changed after dry-run; nothing written")
	}
	for _, document := range plan.Documents {
		if time.Since(plan.Created) > 2*time.Minute {
			return result, errors.New("review expired during writes; completed writes remain")
		}
		if err = c.CheckIdentity(ctx); err != nil {
			return result, err
		}
		actual, err := existing(ctx, c, document)
		if err != nil {
			return result, err
		}
		expected, present := plan.Snapshot.Resources[document.Identity()]
		if (actual != nil) != present || (actual != nil && version(actual.Metadata) != expected) {
			return result, errors.New("owned resource changed during writes; completed writes remain")
		}
		if err = write(ctx, c, document, false); err != nil {
			result.Uncertain = document.Identity()
			return result, fmt.Errorf("write outcome may be unknown for %s; inspect before retrying: %w", document.Identity(), err)
		}
		result.Applied = append(result.Applied, document.Identity())
	}
	return result, nil
}

func Summary(plan Plan) []string {
	return []string{
		fmt.Sprintf("Callers: %s (%s); %d matched Pods", plan.Route.CallerNamespace, plan.Route.Selector(), len(plan.Snapshot.Pods)),
		"Upstream: " + strings.Join(plan.Route.Methods, ",") + " https://" + plan.Route.Upstream + plan.Route.Path + " (path prefix)",
		"Secret reference: " + Namespace + "/" + plan.Route.Secret + " (key: credential; values not read)",
		"Header: " + plan.Route.Header + " (always overwritten)",
		"Workload URL: " + plan.Route.URL(),
	}
}
