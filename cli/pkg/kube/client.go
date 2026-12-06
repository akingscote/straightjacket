// Package kube uses the pinned kubectl transport for existing auth/exec plugins.
package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/akingscote/straightjacket/cli/pkg/config"
	"github.com/akingscote/straightjacket/cli/pkg/process"
)

type Metadata struct {
	Name              string            `json:"name,omitempty"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	ResourceVersion   string            `json:"resourceVersion,omitempty"`
	Generation        int64             `json:"generation,omitempty"`
	DeletionTimestamp string            `json:"deletionTimestamp,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Finalizers        []string          `json:"finalizers,omitempty"`
	OwnerReferences   []struct {
		UID  string `json:"uid"`
		Kind string `json:"kind"`
	} `json:"ownerReferences,omitempty"`
}

type Pod struct {
	Metadata Metadata `json:"metadata"`
	Spec     struct {
		NodeName         string `json:"nodeName"`
		RuntimeClassName string `json:"runtimeClassName"`
		HostNetwork      bool   `json:"hostNetwork"`
		HostPID          bool   `json:"hostPID"`
		HostIPC          bool   `json:"hostIPC"`
		Containers       []struct {
			Name string `json:"name"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		ContainerStatuses []struct {
			Name        string         `json:"name"`
			ContainerID string         `json:"containerID"`
			State       map[string]any `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

type Client struct {
	Cluster config.Cluster
	Runner  process.Runner
	Base    []string
}

func New(base []string, cluster config.Cluster, runner process.Runner) *Client {
	args := append(append([]string{}, base...), "--context", cluster.Context)
	if cluster.Kubeconfig != "" {
		args = append(args, "--kubeconfig", cluster.Kubeconfig)
	}
	return &Client{
		Cluster: cluster, Runner: runner,
		Base: args,
	}
}

func (c *Client) args(values ...string) []string {
	return append(append([]string{}, c.Base...), values...)
}

func (c *Client) Connect(ctx context.Context) error {
	if strings.TrimSpace(c.Cluster.Context) == "" || (c.Cluster.Kubeconfig != "" && !filepath.IsAbs(c.Cluster.Kubeconfig)) {
		return errors.New("a resolved context and an absolute explicit kubeconfig are required")
	}
	output, err := c.Runner.Capture(ctx, c.args("config", "view", "--minify", "-o", "json"), nil)
	if err != nil {
		return err
	}
	var view struct {
		Clusters []struct {
			Cluster struct {
				Server   string `json:"server"`
				Insecure bool   `json:"insecure-skip-tls-verify"`
			} `json:"cluster"`
		} `json:"clusters"`
	}
	if err = json.Unmarshal(output, &view); err != nil || len(view.Clusters) != 1 {
		return errors.New("cannot resolve the explicit kubeconfig context")
	}
	cluster := view.Clusters[0].Cluster
	server, err := url.Parse(cluster.Server)
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil ||
		server.RawQuery != "" || server.Fragment != "" || strings.Trim(server.Path, "/") != "" || cluster.Insecure {
		return errors.New("cluster transport must use an HTTPS origin with TLS verification")
	}
	if c.Cluster.Server != "" && c.Cluster.Server != cluster.Server {
		return errors.New("saved API server differs from this kubeconfig; refusing to retarget")
	}
	c.Cluster.Server = cluster.Server
	c.Base = append(c.Base, "--server", cluster.Server, "--request-timeout=20s")
	var ns struct {
		Metadata Metadata `json:"metadata"`
	}
	if err = c.Read(ctx, "/api/v1/namespaces/kube-system", &ns); err != nil {
		return err
	}
	if ns.Metadata.UID == "" || (c.Cluster.UID != "" && c.Cluster.UID != ns.Metadata.UID) {
		return errors.New("cluster UID differs from the saved identity")
	}
	c.Cluster.UID = ns.Metadata.UID
	return nil
}

func (c *Client) CheckIdentity(ctx context.Context) error {
	var value struct {
		Metadata Metadata `json:"metadata"`
	}
	if err := c.Read(ctx, "/api/v1/namespaces/kube-system", &value); err != nil {
		return err
	}
	if value.Metadata.UID != c.Cluster.UID || value.Metadata.UID == "" {
		return errors.New("cluster identity changed")
	}
	return nil
}

func (c *Client) Read(ctx context.Context, path string, target any) error {
	output, err := c.Runner.Capture(ctx, c.args("get", "--raw", path), nil)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(output, target); err != nil {
		return errors.New("Kubernetes returned invalid JSON")
	}
	return nil
}

// ParallelChecks joins bounded, independent read-only checks before callers act.
func ParallelChecks(ctx context.Context, checks ...func(context.Context) error) error {
	if len(checks) > 8 {
		return errors.New("read-only check concurrency exceeds eight")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failures := make([]error, len(checks))
	var pending sync.WaitGroup
	for index, check := range checks {
		pending.Add(1)
		go func(index int, check func(context.Context) error) {
			defer pending.Done()
			failures[index] = check(ctx)
			if failures[index] != nil {
				cancel()
			}
		}(index, check)
	}
	pending.Wait()
	return errors.Join(failures...)
}

var name = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
var namespace = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func Target(value, ns string) (string, string, error) {
	parts := strings.Split(value, "/")
	if len(parts) == 2 {
		if ns != "" && ns != parts[0] {
			return "", "", errors.New("target namespace conflicts with --namespace")
		}
		ns, value = parts[0], parts[1]
	} else if len(parts) != 1 || ns == "" {
		return "", "", errors.New("use NAMESPACE/POD or POD --namespace NAMESPACE")
	}
	if !ValidName(value) || !ValidNamespace(ns) {
		return "", "", errors.New("invalid Kubernetes Pod or namespace name")
	}
	return ns, value, nil
}

func ValidName(value string) bool {
	if !name.MatchString(value) {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !namespace.MatchString(label) {
			return false
		}
	}
	return true
}
func ValidNamespace(value string) bool { return namespace.MatchString(value) }

func (c *Client) WorkloadPod(ctx context.Context, ns, podName, expectedUID string) (Pod, error) {
	var pod Pod
	if !ValidName(podName) || !ValidNamespace(ns) {
		return pod, errors.New("invalid target")
	}
	var systems []string
	err := ParallelChecks(ctx,
		c.CheckIdentity,
		func(ctx context.Context) error {
			var err error
			systems, err = c.SystemNamespaces(ctx)
			return err
		},
		func(ctx context.Context) error {
			return c.Read(ctx, "/api/v1/namespaces/"+ns+"/pods/"+podName, &pod)
		},
	)
	if err != nil {
		return pod, err
	}
	for _, system := range systems {
		if system == ns {
			return pod, errors.New("platform namespaces are not workload targets")
		}
	}
	if pod.Metadata.UID == "" || pod.Metadata.Name != podName || pod.Metadata.Namespace != ns ||
		(expectedUID != "" && expectedUID != pod.Metadata.UID) ||
		pod.Metadata.DeletionTimestamp != "" || pod.Spec.NodeName == "" ||
		pod.Spec.RuntimeClassName != "gvisor" || pod.Status.Phase != "Running" {
		return pod, errors.New("target is replaced, terminating, or not a running gVisor workload Pod")
	}
	return pod, nil
}

func (c *Client) SystemNamespaces(ctx context.Context) ([]string, error) {
	var installer struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name string `json:"name"`
						Env  []struct {
							Name  string `json:"name"`
							Value string `json:"value"`
						} `json:"env"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := c.Read(ctx, "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer", &installer); err != nil {
		return nil, err
	}
	var systems []string
	for _, container := range installer.Spec.Template.Spec.Containers {
		if container.Name == "installer" {
			for _, item := range container.Env {
				if item.Name == "SYSTEM_NAMESPACES" {
					if err := json.Unmarshal([]byte(item.Value), &systems); err != nil {
						return nil, errors.New("installer namespace scope is invalid")
					}
				}
			}
		}
	}
	if len(systems) == 0 {
		return nil, errors.New("installer does not advertise its authoritative system namespace list")
	}
	for _, system := range systems {
		if !ValidNamespace(system) {
			return nil, errors.New("installer system namespace list is invalid")
		}
	}
	return systems, nil
}

// Optional uses kubectl's NotFound handling without treating permission failures as absence.
func (c *Client) Optional(ctx context.Context, resource, ns, name string, target any) (bool, error) {
	args := []string{"get", resource, name, "--ignore-not-found", "-o", "json"}
	if ns != "" {
		args = append([]string{"-n", ns}, args...)
	}
	output, err := c.Runner.Capture(ctx, c.args(args...), nil)
	if err != nil {
		return false, err
	}
	if len(strings.TrimSpace(string(output))) == 0 {
		return false, nil
	}
	if err = json.Unmarshal(output, target); err != nil {
		return false, errors.New("Kubernetes returned invalid JSON")
	}
	return true, nil
}

func (c *Client) Replace(ctx context.Context, document any, dryRun bool, result any) error {
	body, err := json.Marshal(document)
	if err != nil {
		return err
	}
	args := []string{"replace", "-f", "-", "-o", "json"}
	if dryRun {
		args = append(args, "--dry-run=server")
	}
	output, err := c.Runner.Capture(ctx, c.args(args...), body)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(output, result); err != nil {
		return errors.New("invalid resource acknowledgement")
	}
	return nil
}

func (c *Client) Create(ctx context.Context, document any, dryRun bool, result any) error {
	body, err := json.Marshal(document)
	if err != nil {
		return err
	}
	args := []string{"create", "-f", "-", "-o", "json"}
	if dryRun {
		args = append(args, "--dry-run=server")
	}
	output, err := c.Runner.Capture(ctx, c.args(args...), body)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(output, result); err != nil {
		return errors.New("invalid operation acknowledgement")
	}
	return nil
}

func (c *Client) User(ctx context.Context) (string, error) {
	output, err := c.Runner.Capture(ctx, c.args("auth", "whoami", "-o", "json"), nil)
	if err != nil {
		return "", err
	}
	var value struct {
		Status struct {
			UserInfo struct {
				Username string `json:"username"`
			} `json:"userInfo"`
		} `json:"status"`
	}
	if json.Unmarshal(output, &value) != nil || value.Status.UserInfo.Username == "" {
		return "", errors.New("could not identify the authenticated Kubernetes actor")
	}
	return value.Status.UserInfo.Username, nil
}

func (c *Client) Logs(ctx context.Context, pod Pod, container string, previous bool, tail int, out, errOut io.Writer) error {
	args := []string{"--request-timeout=0", "-n", pod.Metadata.Namespace, "logs", pod.Metadata.Name,
		"-c", container, "--timestamps", fmt.Sprintf("--tail=%d", tail)}
	if previous {
		args = append(args, "--previous")
	} else {
		args = append(args, "--follow")
	}
	return c.Runner.Stream(ctx, c.args(args...), out, errOut)
}
