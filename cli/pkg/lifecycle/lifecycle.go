// Package lifecycle implements the existing SandboxOperation protocol, not runsc.
package lifecycle

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

const API = "/apis/sandbox.straightjacket.dev/v1alpha1"
const protocol = "sandbox.straightjacket.dev/coordination-protocol"
const namespace = "straightjacket-runtime"

type Runtime struct {
	State      string    `json:"state"`
	ObservedAt time.Time `json:"observedAt"`
	PodUID     string    `json:"podUID"`
	NodeName   string    `json:"nodeName"`
	SandboxID  string    `json:"sandboxID"`
}

type Hold struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	RequestedBy string `json:"requestedBy"`
	State       string `json:"state"`
}

type Control struct {
	Metadata kube.Metadata `json:"metadata"`
	Spec     struct {
		PodName string `json:"podName"`
		PodUID  string `json:"podUID"`
	} `json:"spec"`
	Status struct {
		ProtocolVersion   int     `json:"protocolVersion"`
		Revision          int64   `json:"revision"`
		BindingGeneration int64   `json:"bindingGeneration"`
		NodeName          string  `json:"nodeName"`
		SandboxID         string  `json:"sandboxID"`
		Ownership         string  `json:"ownership"`
		PendingAction     any     `json:"pendingAction"`
		Runtime           Runtime `json:"runtime"`
		Holds             []Hold  `json:"holds"`
	} `json:"status"`
}

type OperationSpec struct {
	PodName string `json:"podName"`
	PodUID  string `json:"podUID"`
	Action  string `json:"action"`
}

type Operation struct {
	APIVersion string        `json:"apiVersion"`
	Kind       string        `json:"kind"`
	Metadata   kube.Metadata `json:"metadata"`
	Spec       OperationSpec `json:"spec"`
	Status     struct {
		Phase   string         `json:"phase"`
		Message string         `json:"message"`
		Effect  string         `json:"effect"`
		Runtime Runtime        `json:"runtime"`
		Result  map[string]any `json:"result"`
	} `json:"status"`
}

func (o Operation) Request() map[string]any {
	return map[string]any{
		"apiVersion": o.APIVersion, "kind": o.Kind,
		"metadata": map[string]string{"name": o.Metadata.Name, "namespace": o.Metadata.Namespace},
		"spec":     o.Spec,
	}
}

type Preflight struct {
	Control    Control
	DaemonUID  string
	Generation int64
}

func ready(pod kube.Pod) bool {
	for _, value := range pod.Status.Conditions {
		if value.Type == "Ready" && value.Status == "True" &&
			pod.Metadata.DeletionTimestamp == "" && pod.Status.Phase == "Running" {
			return true
		}
	}
	return false
}

func Inspect(ctx context.Context, client *kube.Client, pod kube.Pod) (Preflight, error) {
	var result Preflight
	var crds [2]struct {
		Metadata kube.Metadata `json:"metadata"`
	}
	var daemon struct {
		Metadata kube.Metadata `json:"metadata"`
		Spec     struct {
			Template struct {
				Metadata kube.Metadata `json:"metadata"`
			} `json:"template"`
		} `json:"spec"`
		Status struct {
			ObservedGeneration int64 `json:"observedGeneration"`
			Desired            int   `json:"desiredNumberScheduled"`
			Ready              int   `json:"numberReady"`
			Updated            int   `json:"updatedNumberScheduled"`
			Available          int   `json:"numberAvailable"`
		} `json:"status"`
	}
	var pods struct {
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []kube.Pod `json:"items"`
	}
	var control Control
	checks := []func(context.Context) error{
		func(ctx context.Context) error {
			return client.Read(ctx, "/apis/apps/v1/namespaces/"+namespace+"/daemonsets/sandbox-controller", &daemon)
		},
		func(ctx context.Context) error {
			return client.Read(ctx, "/api/v1/namespaces/"+namespace+"/pods?labelSelector=app%3Dsandbox-controller&limit=128", &pods)
		},
		func(ctx context.Context) error {
			var err error
			control, err = ReadControl(ctx, client, pod)
			return err
		},
	}
	for index, name := range []string{"sandboxoperations", "sandboxcontrols"} {
		checks = append(checks, func(ctx context.Context) error {
			if err := client.Read(ctx, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"+name+".sandbox.straightjacket.dev", &crds[index]); err != nil {
				return fmt.Errorf("sandbox controller capability unavailable: %w", err)
			}
			return nil
		})
	}
	if err := kube.ParallelChecks(ctx, checks...); err != nil {
		return result, err
	}
	for _, crd := range crds {
		if crd.Metadata.Annotations[protocol] != "1" || crd.Metadata.DeletionTimestamp != "" {
			return result, errors.New("sandbox coordination protocol 1 is required; no legacy fallback")
		}
	}
	s := daemon.Status
	if daemon.Metadata.UID == "" || daemon.Metadata.DeletionTimestamp != "" ||
		daemon.Spec.Template.Metadata.Annotations[protocol] != "1" ||
		daemon.Metadata.Generation < 1 || s.ObservedGeneration < daemon.Metadata.Generation || s.Desired < 1 ||
		s.Ready != s.Desired || s.Updated != s.Desired || s.Available != s.Desired {
		return result, errors.New("sandbox controller rollout is incomplete")
	}
	owned, targetNode := 0, false
	for _, controller := range pods.Items {
		for _, owner := range controller.Metadata.OwnerReferences {
			if owner.UID != daemon.Metadata.UID || owner.Kind != "DaemonSet" {
				continue
			}
			owned++
			if controller.Metadata.Annotations[protocol] != "1" || !ready(controller) {
				return result, errors.New("mixed, terminating or unready controller Pods; wait for rollout")
			}
			targetNode = targetNode || controller.Spec.NodeName == pod.Spec.NodeName
		}
	}
	if pods.Metadata.Continue != "" || owned != s.Desired || !targetNode {
		return result, errors.New("controller coverage is incomplete or exceeds the 128-Pod bound")
	}
	result = Preflight{Control: control, DaemonUID: daemon.Metadata.UID, Generation: daemon.Metadata.Generation}
	return result, nil
}

func ReadControl(ctx context.Context, client *kube.Client, pod kube.Pod) (Control, error) {
	var result Control
	matches, cursor := 0, ""
	for page := 0; ; page++ {
		if page >= 16 {
			return result, errors.New("controller ledger discovery exceeded 2048 entries")
		}
		var values struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []Control `json:"items"`
		}
		path := API + "/namespaces/" + pod.Metadata.Namespace + "/sandboxcontrols?limit=128"
		if cursor != "" {
			path += "&continue=" + url.QueryEscape(cursor)
		}
		if err := client.Read(ctx, path, &values); err != nil {
			return result, err
		}
		for _, item := range values.Items {
			if item.Spec.PodUID == pod.Metadata.UID && item.Spec.PodName == pod.Metadata.Name {
				matches++
				result = item
			}
		}
		cursor = values.Metadata.Continue
		if cursor == "" {
			break
		}
	}
	if matches != 1 || result.Spec.PodUID != pod.Metadata.UID || result.Spec.PodName != pod.Metadata.Name ||
		result.Metadata.Namespace != pod.Metadata.Namespace || result.Metadata.UID == "" {
		return result, errors.New("controller enrollment does not match the selected Pod")
	}
	return result, nil
}

func Check(control Control, pod kube.Pod, action string, now time.Time) error {
	s := control.Status
	age := now.Sub(s.Runtime.ObservedAt)
	if control.Metadata.DeletionTimestamp != "" || s.ProtocolVersion != 1 || s.Revision < 1 ||
		s.BindingGeneration < 1 || s.Ownership != "known" || s.PendingAction != nil ||
		age < 0 || age > 30*time.Second || s.NodeName != pod.Spec.NodeName ||
		s.Runtime.NodeName != s.NodeName || s.Runtime.PodUID != pod.Metadata.UID ||
		!regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(s.SandboxID) ||
		s.Runtime.SandboxID != s.SandboxID ||
		(s.Runtime.State != "paused" && s.Runtime.State != "running") ||
		(s.Runtime.State == "paused") != (len(s.Holds) > 0) {
		return errors.New("sandbox ownership/runtime is stale, unknown or unresolved; no operation submitted")
	}
	for _, hold := range s.Holds {
		if hold.State != "active" || (hold.Kind != "manual" && hold.Kind != "coordinated") || hold.ID == "" || hold.RequestedBy == "" {
			return errors.New("unresolved pause hold; no operation submitted")
		}
		if action == "resume" && hold.Kind != "manual" {
			return errors.New("protected pause hold: its authenticated owner must release it; manual resume refused")
		}
	}
	if action == "snapshot" && len(s.Holds) > 0 {
		return errors.New("resume all holds before snapshotting; snapshot never releases a pause hold")
	}
	return nil
}

func NewOperation(pod kube.Pod, action string) (Operation, error) {
	var operation Operation
	if action != "pause" && action != "resume" && action != "snapshot" {
		return operation, errors.New("unsupported action")
	}
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		return operation, err
	}
	operation.APIVersion = "sandbox.straightjacket.dev/v1alpha1"
	operation.Kind = "SandboxOperation"
	operation.Metadata.Name = "sj-" + action + "-" + hex.EncodeToString(random[:])
	operation.Metadata.Namespace = pod.Metadata.Namespace
	operation.Spec = OperationSpec{PodName: pod.Metadata.Name, PodUID: pod.Metadata.UID, Action: action}
	return operation, nil
}

func ValidateReceipt(expected, actual Operation) error {
	if actual.APIVersion != expected.APIVersion || actual.Kind != expected.Kind ||
		actual.Metadata.Name != expected.Metadata.Name || actual.Metadata.Namespace != expected.Metadata.Namespace ||
		actual.Spec != expected.Spec {
		return errors.New("operation response changed target or action; inspect its recorded name")
	}
	return nil
}

func Submit(ctx context.Context, client *kube.Client, pod kube.Pod, before Preflight, operation Operation, dryRun, safe bool) (Operation, error) {
	var admitted Operation
	user, err := client.User(ctx)
	if err != nil {
		return admitted, err
	}
	if strings.HasPrefix(user, "system:serviceaccount:") {
		return admitted, errors.New("manual CLI actions require user credentials; service accounts must use coordinated hold requests")
	}
	if err = Check(before.Control, pod, operation.Spec.Action, time.Now()); err != nil {
		return admitted, err
	}
	if safe || dryRun {
		if err = client.Create(ctx, operation.Request(), true, &admitted); err != nil {
			return admitted, err
		}
		if err = ValidateReceipt(operation, admitted); err != nil {
			return admitted, err
		}
		if dryRun {
			return admitted, nil
		}
		current, err := client.WorkloadPod(ctx, pod.Metadata.Namespace, pod.Metadata.Name, pod.Metadata.UID)
		if err != nil {
			return admitted, err
		}
		if current.Spec.NodeName != pod.Spec.NodeName {
			return admitted, errors.New("Pod node changed")
		}
		after, err := Inspect(ctx, client, current)
		if err != nil {
			return admitted, err
		}
		if before.DaemonUID != after.DaemonUID || before.Generation != after.Generation ||
			before.Control.Metadata.UID != after.Control.Metadata.UID ||
			before.Control.Status.Revision != after.Control.Status.Revision ||
			before.Control.Status.BindingGeneration != after.Control.Status.BindingGeneration {
			return admitted, errors.New("controller or ownership changed after review; no operation submitted")
		}
		if err = Check(after.Control, current, operation.Spec.Action, time.Now()); err != nil {
			return admitted, err
		}
	}
	if err = client.Create(ctx, operation.Request(), false, &admitted); err != nil {
		return admitted, fmt.Errorf("create outcome may be unknown; inspect operation %s before retrying: %w", operation.Metadata.Name, err)
	}
	if err = ValidateReceipt(operation, admitted); err != nil {
		return admitted, err
	}
	if admitted.Metadata.UID == "" {
		return admitted, errors.New("operation receipt has no UID; inspect before retrying")
	}
	return admitted, nil
}

func Wait(ctx context.Context, client *kube.Client, expected Operation) (Operation, error) {
	delay := 250 * time.Millisecond
	for {
		var current Operation
		if err := kube.ParallelChecks(ctx,
			client.CheckIdentity,
			func(ctx context.Context) error {
				return client.Read(ctx, API+"/namespaces/"+expected.Metadata.Namespace+"/sandboxoperations/"+expected.Metadata.Name, &current)
			},
		); err != nil {
			return expected, err
		}
		if err := ValidateReceipt(expected, current); err != nil {
			return current, err
		}
		if current.Metadata.UID != expected.Metadata.UID {
			return current, errors.New("operation was replaced")
		}
		switch current.Status.Phase {
		case "Succeeded":
			return current, nil
		case "Failed":
			return current, fmt.Errorf("operation failed: %s", current.Status.Message)
		case "", "Pending", "Running":
		default:
			return current, fmt.Errorf("unknown operation phase %q", current.Status.Phase)
		}
		select {
		case <-ctx.Done():
			return current, fmt.Errorf("wait ended; operation %s may still be running (do not repeat it): %w", expected.Metadata.Name, ctx.Err())
		case <-time.After(delay):
		}
		if delay < 2*time.Second {
			delay *= 2
		}
	}
}
