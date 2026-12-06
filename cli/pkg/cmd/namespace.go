package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"sync"

	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

const namespaceConcurrency = 8
const namespacePodLimit = 256

type namespaceResult struct {
	Pod       string          `json:"pod"`
	UID       string          `json:"pod_uid"`
	State     string          `json:"state"`
	Operation string          `json:"operation,omitempty"`
	Message   string          `json:"message,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
}

func namespacePods(ctx context.Context, client *kube.Client, namespace string) ([]kube.Pod, error) {
	if !kube.ValidNamespace(namespace) {
		return nil, errors.New("invalid namespace")
	}
	if err := client.CheckIdentity(ctx); err != nil {
		return nil, err
	}
	systems, err := client.SystemNamespaces(ctx)
	if err != nil {
		return nil, err
	}
	for _, system := range systems {
		if namespace == system {
			return nil, errors.New("platform namespaces cannot be paused or resumed")
		}
	}
	var pods []kube.Pod
	cursor := ""
	seen := map[string]bool{}
	seenNames := map[string]bool{}
	for page := 0; page < 16; page++ {
		var result struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []kube.Pod `json:"items"`
		}
		path := "/api/v1/namespaces/" + namespace + "/pods?limit=128"
		if cursor != "" {
			path += "&continue=" + url.QueryEscape(cursor)
		}
		if err := client.Read(ctx, path, &result); err != nil {
			return nil, err
		}
		if len(pods)+len(result.Items) > namespacePodLimit {
			return nil, errors.New("namespace exceeds the 256-Pod bound; no operations submitted")
		}
		for _, pod := range result.Items {
			if pod.Metadata.Namespace != namespace || !kube.ValidName(pod.Metadata.Name) ||
				pod.Metadata.UID == "" || seen[pod.Metadata.UID] || seenNames[pod.Metadata.Name] {
				return nil, errors.New("namespace inventory has invalid or duplicate Pod identities")
			}
			seen[pod.Metadata.UID] = true
			seenNames[pod.Metadata.Name] = true
			pods = append(pods, pod)
		}
		if result.Metadata.Continue == "" {
			sort.Slice(pods, func(i, j int) bool { return pods[i].Metadata.Name < pods[j].Metadata.Name })
			return pods, nil
		}
		if result.Metadata.Continue == cursor {
			return nil, errors.New("namespace pagination did not advance")
		}
		cursor = result.Metadata.Continue
	}
	return nil, errors.New("namespace inventory exceeded its pagination bound; no operations submitted")
}

func (o *ActionOptions) runNamespace(ctx context.Context, f *command.Factory) error {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	client, err := f.Client(ctx)
	if err != nil {
		return err
	}
	pods, err := namespacePods(ctx, client, o.Namespace)
	if err != nil {
		return err
	}
	if len(pods) == 0 {
		return errors.New("namespace contains no Pods; no operations submitted")
	}
	results := make([]namespaceResult, len(pods))
	var eligible []int
	scheduled := make([]bool, len(pods))
	skipped := 0
	for index, pod := range pods {
		row := namespaceResult{Pod: pod.Metadata.Name, UID: pod.Metadata.UID}
		switch {
		case pod.Metadata.DeletionTimestamp != "" || pod.Status.Phase != "Running" || pod.Spec.NodeName == "":
			row.State, row.Message = "Skipped", "no eligible running sandbox (pending, terminating or completed)"
			skipped++
		case pod.Spec.RuntimeClassName != "gvisor" || pod.Spec.HostNetwork || pod.Spec.HostPID || pod.Spec.HostIPC:
			row.State, row.Message = "Error", "not a restricted gVisor workload"
		default:
			eligible = append(eligible, index)
			scheduled[index] = true
		}
		results[index] = row
	}
	fmt.Fprintf(f.ErrOut, "%s namespace %s: %d eligible Pods, concurrency %d. Targets are pinned to this inventory; new Pods are not included. This is not atomic; failures never roll back other Pods.\n", o.Action, o.Namespace, len(eligible), namespaceConcurrency)
	if o.Action == "pause" {
		fmt.Fprintln(f.ErrOut, "Pause has no expiry. Resume explicitly.")
	}
	jobs := make(chan int, len(eligible))
	completed := make(chan int, len(eligible))
	for _, index := range eligible {
		jobs <- index
	}
	close(jobs)
	var workers sync.WaitGroup
	var outputMu sync.Mutex
	for worker := 0; worker < min(namespaceConcurrency, len(eligible)); worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for index := range jobs {
				pod := pods[index]
				row := &results[index]
				if err := ctx.Err(); err != nil {
					row.State, row.Message = "Error", "not submitted: "+err.Error()
					completed <- index
					continue
				}
				target, err := client.WorkloadPod(ctx, o.Namespace, pod.Metadata.Name, pod.Metadata.UID)
				options := *o
				options.TargetOptions = TargetOptions{Namespace: o.Namespace, PodName: pod.Metadata.Name, ExpectedUID: pod.Metadata.UID}
				options.operationName = ""
				options.onOperation = func(operation lifecycle.Operation) {
					outputMu.Lock()
					defer outputMu.Unlock()
					fmt.Fprintf(f.ErrOut, "Operation for %s/%s (UID %s): %s\n", o.Namespace, pod.Metadata.Name, pod.Metadata.UID, operation.Metadata.Name)
				}
				var output, diagnostics bytes.Buffer
				factory := *f
				factory.Out, factory.ErrOut, factory.Output = &output, &diagnostics, "json"
				if err == nil {
					err = options.runPod(ctx, &factory, client, target)
				}
				row.Operation = options.operationName
				if err != nil {
					row.State, row.Message = "Error", err.Error()
				} else {
					row.State = "Succeeded"
					if o.DryRun {
						row.State = "DryRun"
					} else if !o.Wait {
						row.State = "Submitted"
					}
					row.Result = append(json.RawMessage(nil), output.Bytes()...)
				}
				completed <- index
			}
		}()
	}
	go func() {
		workers.Wait()
		close(completed)
	}()
	for index := range completed {
		if f.Output == "text" {
			row := results[index]
			outputMu.Lock()
			fmt.Fprintf(f.Out, "%s/%s\t%s\t%s\t%s\n", o.Namespace, row.Pod, row.State, row.Operation, row.Message)
			outputMu.Unlock()
		}
	}
	failed := 0
	for index, row := range results {
		if row.State == "Error" && row.Operation != "" {
			// A failed create/wait can have an uncertain outcome. Preserve its name.
			fmt.Fprintf(f.ErrOut, "Inspect: sj operation %s -n %s using the same cluster selection; do not blindly repeat this namespace action.\n", row.Operation, o.Namespace)
		}
		if row.State == "Error" {
			failed++
		}
		if f.Output == "text" && !scheduled[index] {
			fmt.Fprintf(f.Out, "%s/%s\t%s\t%s\n", o.Namespace, row.Pod, row.State, row.Message)
		}
	}
	if f.Output == "json" {
		if err := printJSON(f, map[string]any{"action": o.Action, "namespace": o.Namespace,
			"cluster_uid": client.Cluster.UID, "concurrency": namespaceConcurrency,
			"eligible": len(eligible), "skipped": skipped, "errors": failed, "results": results}); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d Pod operations failed or have uncertain outcomes; other results remain in effect", failed)
	}
	if len(eligible) == 0 {
		return errors.New("no eligible running gVisor Pods; no operations submitted")
	}
	return nil
}
