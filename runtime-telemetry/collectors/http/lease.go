// Fixed Kubernetes cleanup for one owned HTTP capture lease.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const captureLabel = "straightjacket.dev/body-capture"
const baselinePath = "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/non-system-dns-https-allowlist"
const httpPolicyPath = "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/sj-profile-external-http"
const egressScopeLabel = "straightjacket.dev/egress-scope"

type leaseControl struct {
	Namespace, Pod, PodUID, Lease, LeaseUID, BaselineVersion string
	HTTPPolicyVersion                                        string
	EgressPolicyName, EgressPolicyVersion                    string
	ExpiresAt                                                time.Time
	client                                                   *http.Client
	base                                                     string
}

type objectMeta struct {
	Metadata struct {
		UID               string            `json:"uid"`
		ResourceVersion   string            `json:"resourceVersion"`
		Generation        int64             `json:"generation"`
		Labels            map[string]string `json:"labels"`
		DeletionTimestamp string            `json:"deletionTimestamp"`
	} `json:"metadata"`
	Data map[string]string `json:"data"`
	Spec struct {
		RuntimeClassName string `json:"runtimeClassName"`
		NodeName         string `json:"nodeName"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

func (l *leaseControl) initialize() error {
	ca, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return fmt.Errorf("Kubernetes API CA is unavailable")
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if host == "" {
		return fmt.Errorf("Kubernetes API host is unavailable")
	}
	if port == "" {
		port = "443"
	}
	l.base = "https://" + net.JoinHostPort(host, port)
	l.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
	return nil
}

func (l *leaseControl) api(method, path string, body any) (objectMeta, int, error) {
	var result objectMeta
	encoded, err := json.Marshal(body)
	if err != nil {
		return result, 0, err
	}
	token, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return result, 0, err
	}
	request, err := http.NewRequestWithContext(context.Background(), method, l.base+path, bytes.NewReader(encoded))
	if err != nil {
		return result, 0, err
	}
	request.Header.Set("Authorization", "Bearer "+string(bytes.TrimSpace(token)))
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	if method == "PATCH" {
		request.Header.Set("Content-Type", "application/json-patch+json")
	}
	response, err := l.client.Do(request)
	if err != nil {
		return result, 0, fmt.Errorf("Kubernetes API transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return result, response.StatusCode, fmt.Errorf("Kubernetes API returned HTTP %d", response.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
	return result, response.StatusCode, err
}

func (l *leaseControl) leasePath() string {
	return "/api/v1/namespaces/" + l.Namespace + "/configmaps/sj-capture-" + l.Lease
}

func (l *leaseControl) check() error {
	lease, _, err := l.api("GET", l.leasePath(), nil)
	if err != nil || lease.Metadata.UID != l.LeaseUID || lease.Metadata.DeletionTimestamp != "" ||
		lease.Metadata.Labels[captureLabel] != l.Lease ||
		lease.Data["purpose"] != "bounded-body-capture-lease" || lease.Data["contract"] != "v1" ||
		lease.Data["pod"] != l.Pod || lease.Data["pod_uid"] != l.PodUID ||
		lease.Data["baseline_version"] != l.BaselineVersion ||
		lease.Data["http_policy_version"] != l.HTTPPolicyVersion ||
		lease.Data["egress_policy_name"] != l.EgressPolicyName ||
		lease.Data["egress_policy_version"] != l.EgressPolicyVersion {
		return fmt.Errorf("capture lease changed or could not be verified")
	}
	expires, err := strconv.ParseFloat(lease.Data["expires_at"], 64)
	remaining := expires - float64(time.Now().UnixNano())/1e9
	if err != nil || math.IsNaN(remaining) || remaining <= 0 || remaining > 900 {
		return fmt.Errorf("capture lease expired or has an invalid deadline")
	}
	deadline := time.Unix(0, int64(expires*1e9))
	if !l.ExpiresAt.IsZero() && !l.ExpiresAt.Equal(deadline) {
		return fmt.Errorf("capture lease deadline changed")
	}
	l.ExpiresAt = deadline
	pod, _, err := l.api("GET", "/api/v1/namespaces/"+l.Namespace+"/pods/"+l.Pod, nil)
	if err != nil || pod.Metadata.UID != l.PodUID || pod.Metadata.DeletionTimestamp != "" ||
		pod.Spec.RuntimeClassName != "gvisor" || pod.Status.Phase != "Running" ||
		pod.Spec.NodeName == "" || pod.Spec.NodeName != lease.Data["node"] ||
		(pod.Metadata.Labels[captureLabel] != "" && pod.Metadata.Labels[captureLabel] != l.Lease) {
		return fmt.Errorf("capture Pod identity or placement changed")
	}
	if err := l.checkScopedPolicy(lease, pod); err != nil {
		return err
	}
	baseline, _, err := l.api("GET", baselinePath, nil)
	version := baseline.Metadata.UID + ":" + strconv.FormatInt(baseline.Metadata.Generation, 10)
	if err != nil || version != l.BaselineVersion {
		return fmt.Errorf("baseline network policy changed or could not be verified")
	}
	httpPolicy, code, err := l.api("GET", httpPolicyPath, nil)
	if l.HTTPPolicyVersion == "" && code == 404 {
		return nil
	}
	version = httpPolicy.Metadata.UID + ":" + strconv.FormatInt(httpPolicy.Metadata.Generation, 10)
	if err != nil || version != l.HTTPPolicyVersion {
		return fmt.Errorf("reviewed HTTP/80 policy changed or could not be verified")
	}
	return nil
}

func (l *leaseControl) checkScopedPolicy(lease, pod objectMeta) error {
	if l.EgressPolicyName == "" {
		if _, scoped := pod.Metadata.Labels[egressScopeLabel]; scoped {
			return fmt.Errorf("capture Pod egress scope changed")
		}
		return nil
	}
	var labels map[string]string
	if err := json.Unmarshal([]byte(lease.Data["egress_scope_labels"]), &labels); err != nil ||
		labels["k8s:"+egressScopeLabel] == "" {
		return fmt.Errorf("capture egress scope could not be verified")
	}
	for key, value := range labels {
		if !strings.HasPrefix(key, "k8s:") || pod.Metadata.Labels[strings.TrimPrefix(key, "k8s:")] != value {
			return fmt.Errorf("capture Pod egress scope changed")
		}
	}
	policy, _, err := l.api("GET", "/apis/cilium.io/v2/namespaces/"+l.Namespace+"/ciliumnetworkpolicies/"+l.EgressPolicyName, nil)
	version := policy.Metadata.UID + ":" + strconv.FormatInt(policy.Metadata.Generation, 10)
	if err != nil || policy.Metadata.DeletionTimestamp != "" || version != l.EgressPolicyVersion {
		return fmt.Errorf("scoped egress policy changed or could not be verified")
	}
	return nil
}

func (l *leaseControl) cleanup() error {
	lease, code, err := l.api("GET", l.leasePath(), nil)
	if code == 404 {
		return nil
	}
	if err != nil || lease.Metadata.UID != l.LeaseUID {
		return fmt.Errorf("cleanup could not verify lease ownership")
	}
	path := "/api/v1/namespaces/" + l.Namespace + "/pods/" + l.Pod
	for attempt := 0; attempt < 3; attempt++ {
		pod, code, err := l.api("GET", path, nil)
		if code == 404 {
			break
		}
		if err != nil {
			return fmt.Errorf("cleanup could not inspect the selected Pod")
		}
		if pod.Metadata.UID != l.PodUID || pod.Metadata.Labels[captureLabel] != l.Lease {
			break
		}
		patch := []map[string]any{
			{"op": "test", "path": "/metadata/uid", "value": l.PodUID},
			{"op": "test", "path": "/metadata/resourceVersion", "value": pod.Metadata.ResourceVersion},
			{"op": "test", "path": "/metadata/labels/straightjacket.dev~1body-capture", "value": l.Lease},
			{"op": "remove", "path": "/metadata/labels/straightjacket.dev~1body-capture"},
		}
		_, code, err = l.api("PATCH", path, patch)
		if err == nil {
			break
		}
		if (code != 409 && code != 422) || attempt == 2 {
			return fmt.Errorf("cleanup could not restore the Pod's baseline route")
		}
	}
	_, _, err = l.api("DELETE", l.leasePath(), map[string]any{
		"apiVersion": "v1", "kind": "DeleteOptions",
		"preconditions":     map[string]string{"uid": l.LeaseUID},
		"propagationPolicy": "Foreground",
	})
	if err != nil {
		return fmt.Errorf("cleanup could not delete the owned capture lease")
	}
	return nil
}
