// Package testutil provides offline fixtures for CLI tests.
package testutil

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/config"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

const PodUID = "12345678-1234-1234-1234-123456789abc"
const Protocol = "sandbox.straightjacket.dev/coordination-protocol"

type Call struct {
	Args  []string
	Input []byte
}

type Fake struct {
	Mu             sync.Mutex
	Calls          []Call
	Resources      map[string]any
	ReadErrors     map[string]error
	User           string
	Server         string
	Insecure       bool
	CurrentContext string
	ContextErrors  map[string]error
	Tool           string
	FailCreate     bool
	OnCreate       func(bool, map[string]any) error
	OnWrite        func(string, bool, map[string]any) error
	OnRead         func(string)
	OnStream       func(context.Context, []string, io.Writer) error
}

func New(t *testing.T) *Fake {
	t.Helper()
	dir := t.TempDir()
	tool := filepath.Join(dir, "kubectl")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\nexit 99\n"), 0700); err != nil {
		t.Fatal(err)
	}
	pod := Pod()
	controller := map[string]any{
		"metadata": map[string]any{"name": "controller", "uid": "controller-uid", "namespace": "straightjacket-runtime",
			"annotations":     map[string]string{Protocol: "1"},
			"ownerReferences": []any{map[string]string{"uid": "daemon-uid", "kind": "DaemonSet"}}},
		"spec":   map[string]any{"nodeName": "node-one"},
		"status": map[string]any{"phase": "Running", "conditions": []any{map[string]string{"type": "Ready", "status": "True"}}},
	}
	f := &Fake{
		Resources: map[string]any{}, User: "human-test", Server: "https://kube.example.test", Tool: tool,
		CurrentContext: "lab-context",
	}
	f.Resources["/api/v1/namespaces/kube-system"] = map[string]any{"metadata": map[string]string{"uid": "cluster-one"}}
	f.Resources["/api/v1/namespaces/workloads/pods/example"] = pod
	f.Resources["/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer"] = map[string]any{
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"containers": []any{map[string]any{"name": "installer", "env": []any{
				map[string]string{"name": "SYSTEM_NAMESPACES", "value": `["kube-system","straightjacket-runtime"]`},
			}}},
		}}},
	}
	for _, kind := range []string{"sandboxoperations", "sandboxcontrols"} {
		f.Resources["/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"+kind+".sandbox.straightjacket.dev"] =
			map[string]any{"metadata": map[string]any{"uid": kind + "-uid", "annotations": map[string]string{Protocol: "1"}}}
	}
	f.Resources["/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/sandbox-controller"] = map[string]any{
		"metadata": map[string]any{"name": "sandbox-controller", "uid": "daemon-uid", "generation": 2},
		"spec":     map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": map[string]string{Protocol: "1"}}}},
		"status":   map[string]any{"observedGeneration": 2, "desiredNumberScheduled": 1, "numberReady": 1, "updatedNumberScheduled": 1, "numberAvailable": 1},
	}
	f.Resources["/api/v1/namespaces/straightjacket-runtime/pods?labelSelector=app%3Dsandbox-controller&limit=128"] = map[string]any{
		"items": []any{controller},
	}
	f.Resources["/apis/sandbox.straightjacket.dev/v1alpha1/namespaces/workloads/sandboxcontrols?limit=128"] =
		map[string]any{"items": []any{Control()}}
	return f
}

func Pod() map[string]any {
	return map[string]any{
		"metadata": map[string]any{"name": "example", "namespace": "workloads", "uid": PodUID},
		"spec": map[string]any{"nodeName": "node-one", "runtimeClassName": "gvisor",
			"containers": []any{map[string]string{"name": "app"}}},
		"status": map[string]any{"phase": "Running", "containerStatuses": []any{
			map[string]any{"name": "app", "containerID": "containerd://test-container", "state": map[string]any{"running": map[string]any{}}},
		}},
	}
}

func Control() map[string]any {
	return map[string]any{
		"metadata": map[string]any{"name": "controller-owned-name", "namespace": "workloads", "uid": "control-uid"},
		"spec":     map[string]any{"podUID": PodUID, "podName": "example"},
		"status": map[string]any{
			"protocolVersion": 1, "bindingGeneration": 1, "revision": 3, "ownership": "known",
			"nodeName": "node-one", "sandboxID": strings.Repeat("a", 64),
			"runtime": map[string]any{"state": "running", "observedAt": time.Now().UTC().Format(time.RFC3339Nano),
				"podUID": PodUID, "nodeName": "node-one", "sandboxID": strings.Repeat("a", 64)},
			"holds": []any{},
		},
	}
}

func JSON(t *testing.T, value any, target any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, target); err != nil {
		t.Fatal(err)
	}
}

func (f *Fake) Capture(_ context.Context, args []string, input []byte) ([]byte, error) {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	f.Calls = append(f.Calls, Call{append([]string{}, args...), append([]byte{}, input...)})
	for i, arg := range args {
		if arg == "current-context" {
			return []byte(f.CurrentContext), nil
		}
		if arg == "where" {
			return []byte(filepath.Dir(f.Tool)), nil
		}
		if arg == "which" {
			return []byte(f.Tool), nil
		}
		if arg == "view" && i > 0 && args[i-1] == "config" {
			for j, item := range args {
				if item == "--context" {
					if err := f.ContextErrors[args[j+1]]; err != nil {
						return nil, err
					}
				}
			}
			return json.Marshal(map[string]any{"clusters": []any{map[string]any{"cluster": map[string]any{"server": f.Server, "insecure-skip-tls-verify": f.Insecure}}}})
		}
		if arg == "--raw" {
			path := args[i+1]
			if f.OnRead != nil {
				f.OnRead(path)
			}
			if err := f.ReadErrors[path]; err != nil {
				return nil, err
			}
			value, ok := f.Resources[path]
			if !ok {
				return nil, errors.New("fake resource not found: " + path)
			}
			return json.Marshal(value)
		}
		if arg == "whoami" {
			return json.Marshal(map[string]any{"status": map[string]any{"userInfo": map[string]string{"username": f.User}}})
		}
		if arg == "--ignore-not-found" {
			resource, name := args[i-2], args[i-1]
			namespace := ""
			for j, item := range args {
				if item == "-n" {
					namespace = args[j+1]
				}
			}
			plural, group, _ := strings.Cut(resource, ".")
			version := map[string]string{
				"gateway.envoyproxy.io":     "v1alpha1",
				"gateway.networking.k8s.io": "v1",
				"cilium.io":                 "v2",
			}[group]
			if version == "" {
				return nil, errors.New("unexpected optional resource: " + resource)
			}
			scope := ""
			if namespace != "" {
				scope = "/namespaces/" + namespace
			}
			path := "/apis/" + group + "/" + version + scope + "/" + plural + "/" + name
			if f.OnRead != nil {
				f.OnRead(path)
			}
			if err := f.ReadErrors[path]; err != nil {
				return nil, err
			}
			value, found := f.Resources[path]
			if !found {
				return nil, nil
			}
			return json.Marshal(value)
		}
		if arg == "create" || arg == "replace" {
			var value map[string]any
			if err := json.Unmarshal(input, &value); err != nil {
				return nil, err
			}
			dry := false
			for _, v := range args {
				dry = dry || v == "--dry-run=server"
			}
			if f.OnCreate != nil {
				if err := f.OnCreate(dry, value); err != nil {
					return nil, err
				}
			}
			if f.OnWrite != nil {
				if err := f.OnWrite(arg, dry, value); err != nil {
					return nil, err
				}
			}
			kind, _ := value["kind"].(string)
			if plural := map[string]string{"Backend": "backends", "HTTPRouteFilter": "httproutefilters",
				"HTTPRoute": "httproutes", "CiliumNetworkPolicy": "ciliumnetworkpolicies",
				"CiliumClusterwideNetworkPolicy": "ciliumclusterwidenetworkpolicies"}[kind]; plural != "" {
				meta := value["metadata"].(map[string]any)
				if !dry {
					if f.FailCreate {
						return nil, errors.New("connection dropped after write")
					}
					if meta["uid"] == nil {
						meta["uid"] = "uid-" + meta["name"].(string)
					}
					meta["resourceVersion"] = "written"
					scope := ""
					if ns, _ := meta["namespace"].(string); ns != "" {
						scope = "/namespaces/" + ns
					}
					path := "/apis/" + value["apiVersion"].(string) + scope + "/" + plural + "/" + meta["name"].(string)
					f.Resources[path] = value
				}
				return json.Marshal(value)
			}
			if arg == "replace" {
				return nil, errors.New("unexpected replacement kind")
			}
			if !dry {
				if f.FailCreate {
					return nil, errors.New("connection dropped after create")
				}
				meta := value["metadata"].(map[string]any)
				meta["uid"] = "operation-uid"
				if _, exists := value["status"]; !exists {
					value["status"] = map[string]any{"phase": "Succeeded", "effect": "hold-acquired"}
				}
				f.Resources["/apis/sandbox.straightjacket.dev/v1alpha1/namespaces/workloads/sandboxoperations/"+meta["name"].(string)] = value
			}
			return json.Marshal(value)
		}
	}
	return nil, errors.New("unexpected fake invocation")
}

func (f *Fake) Stream(ctx context.Context, args []string, out, _ io.Writer) error {
	f.Mu.Lock()
	f.Calls = append(f.Calls, Call{Args: append([]string{}, args...)})
	f.Mu.Unlock()
	if f.OnStream != nil {
		return f.OnStream(ctx, args, out)
	}
	_, err := io.WriteString(out, "fixture event\n")
	return err
}

func (f *Fake) Client() *kube.Client {
	return kube.New([]string{f.Tool}, config.Cluster{
		Context: "lab-context", Kubeconfig: "/private/lab.kubeconfig", Server: f.Server, UID: "cluster-one",
	}, f)
}

func (f *Fake) Factory(t *testing.T, out, errOut io.Writer) *command.Factory {
	t.Helper()
	repo := t.TempDir()
	for _, name := range []string{"mise.toml", "cli/go.mod", "runtime-telemetry/pyproject.toml"} {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "settings", "config.json")
	if err := config.Add(path, "lab", f.Client().Cluster); err != nil {
		t.Fatal(err)
	}
	return &command.Factory{Runner: f, Out: out, ErrOut: errOut, Cluster: "lab", ConfigPath: path, Repository: repo, Output: "text"}
}

func (f *Fake) Creates(dry bool) int {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	n := 0
	for _, call := range f.Calls {
		create, isDry := false, false
		for _, arg := range call.Args {
			create = create || arg == "create"
			isDry = isDry || arg == "--dry-run=server"
		}
		if create && isDry == dry {
			n++
		}
	}
	return n
}
