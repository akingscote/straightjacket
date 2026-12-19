// Package cmd follows kubectl's NewCmd/Options/Complete/Validate/Run organization.
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/config"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

func NewRoot(f *command.Factory) *cobra.Command {
	root := &cobra.Command{
		Use: "sj", Short: "Straightjacket workload controls and telemetry",
		Long:          "Operate existing gVisor workload controllers using standard kubeconfig selection. The resolved context and cluster identity are pinned for each operation. No implicit installation.",
		SilenceErrors: true, SilenceUsage: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if f.Output != "text" && f.Output != "json" {
				return errors.New("--output must be text or json")
			}
			for name, value := range map[string]string{"context": f.Context, "kubeconfig": f.Kubeconfig, "cluster": f.Cluster} {
				if cmd.Root().PersistentFlags().Changed(name) && strings.TrimSpace(value) == "" {
					return fmt.Errorf("--%s cannot be empty", name)
				}
			}
			return nil
		},
	}
	root.SetOut(f.Out)
	root.SetErr(f.ErrOut)
	root.PersistentFlags().StringVar(&f.Cluster, "cluster", f.Cluster, "Optional saved cluster alias instead of standard kubeconfig selection")
	root.PersistentFlags().StringVar(&f.Context, "context", f.Context, "Kubernetes context (default: current context)")
	root.PersistentFlags().StringVar(&f.Kubeconfig, "kubeconfig", f.Kubeconfig, "Kubeconfig file (default: KUBECONFIG or ~/.kube/config)")
	root.PersistentFlags().StringVar(&f.ConfigPath, "config", f.ConfigPath, "CLI metadata file (default: user config directory/straightjacket/config.json)")
	root.PersistentFlags().StringVar(&f.Repository, "repository", f.Repository, "Repository checkout (or SJ_REPOSITORY)")
	root.PersistentFlags().StringVarP(&f.Output, "output", "o", "text", "Output: text or json; HTTP text decodes previews, HTTP json preserves raw chunks")
	root.AddCommand(newConfig(f), newStatus(f), newOperation(f), newLogs(f), newTrace(f), newCollect(f), newSubscribe(f), newCredentials(f), newExport(f), newPcap(f), newStart(f), newDownload(f))
	for _, action := range []string{"pause", "resume", "snapshot"} {
		root.AddCommand(NewCmdAction(f, action))
	}
	return root
}

func printJSON(f *command.Factory, value any) error {
	encoder := json.NewEncoder(f.Out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func newConfig(f *command.Factory) *cobra.Command {
	group := &cobra.Command{Use: "config", Short: "Manage explicit cluster aliases (no credentials stored)"}
	var contextName, kubeconfig string
	add := &cobra.Command{
		Use:   "add ALIAS --context CONTEXT --kubeconfig PATH",
		Short: "Verify and pin an existing cluster; never import or replace credentials",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !config.AliasPattern.MatchString(args[0]) || contextName == "" || kubeconfig == "" {
				return errors.New("provide a valid alias, --context and --kubeconfig")
			}
			path, err := filepath.Abs(kubeconfig)
			if err != nil {
				return err
			}
			if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
				return errors.New("kubeconfig must be an existing regular file")
			}
			base, err := f.Base(cmd.Context())
			if err != nil {
				return err
			}
			client := kube.New(base, config.Cluster{Context: contextName, Kubeconfig: path}, f.Runner)
			if err = client.Connect(cmd.Context()); err != nil {
				return err
			}
			file, err := f.ConfigFile()
			if err != nil {
				return err
			}
			if err = config.Add(file, args[0], client.Cluster); err != nil {
				return err
			}
			if f.Output == "json" {
				return printJSON(f, map[string]any{"alias": args[0], "cluster": client.Cluster})
			}
			fmt.Fprintf(f.Out, "Saved %s: context %s, cluster UID %s\n", args[0], contextName, client.Cluster.UID)
			return nil
		},
	}
	add.Flags().StringVar(&contextName, "context", "", "Existing workload Kubernetes context")
	add.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Existing isolated kubeconfig")
	list := &cobra.Command{
		Use: "list", Short: "List saved cluster metadata; no connection is made", Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			path, err := f.ConfigFile()
			if err != nil {
				return err
			}
			value, err := config.Load(path)
			if err != nil {
				return err
			}
			if f.Output == "json" {
				return printJSON(f, value)
			}
			names := make([]string, 0, len(value.Clusters))
			for name := range value.Clusters {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				c := value.Clusters[name]
				fmt.Fprintf(f.Out, "%s\t%s\t%s\n", name, c.Context, c.UID)
			}
			return nil
		},
	}
	group.AddCommand(add, list)
	return group
}

type TargetOptions struct {
	Namespace   string
	PodName     string
	ExpectedUID string
}

func (o *TargetOptions) Flags(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&o.Namespace, "namespace", "n", "", "Namespace when using an unqualified Pod name")
	cmd.Flags().StringVar(&o.ExpectedUID, "pod-uid", "", "Optional expected Pod UID (refuse replacements)")
}

func (o *TargetOptions) Complete(target string) error {
	ns, name, err := kube.Target(target, o.Namespace)
	if err != nil {
		return err
	}
	o.Namespace, o.PodName = ns, name
	return nil
}

func (o *TargetOptions) Resolve(ctx context.Context, f *command.Factory) (*kube.Client, kube.Pod, error) {
	client, err := f.Client(ctx)
	if err != nil {
		return nil, kube.Pod{}, err
	}
	pod, err := client.WorkloadPod(ctx, o.Namespace, o.PodName, o.ExpectedUID)
	return client, pod, err
}

type ActionOptions struct {
	TargetOptions
	Action        string
	DryRun        bool
	Wait          bool
	Timeout       time.Duration
	DownloadSAS   bool
	Safe          bool
	namespaceMode bool
	operationName string
	onOperation   func(lifecycle.Operation)
}

func NewCmdAction(f *command.Factory, action string) *cobra.Command {
	o := &ActionOptions{Action: action, Wait: true, Timeout: 2 * time.Minute}
	if action == "snapshot" {
		o.Timeout = 10 * time.Minute
	}
	cmd := &cobra.Command{
		Use: action + " [NAMESPACE/POD | POD --namespace NAME | --namespace NAME]",
		Short: map[string]string{
			"pause":    "Pause a whole gVisor Pod indefinitely",
			"resume":   "Release manual pause ownership; refuse protected holds",
			"snapshot": "Checkpoint and leave running; upload sensitive state to configured Blob storage",
		}[action],
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			o.namespaceMode = len(args) == 0
			if o.namespaceMode {
				if action == "snapshot" || !kube.ValidNamespace(o.Namespace) || o.ExpectedUID != "" {
					return errors.New("provide a Pod, or use pause/resume --namespace NAME without --pod-uid")
				}
			} else {
				if err := o.Complete(args[0]); err != nil {
					return err
				}
			}
			if err := o.Validate(); err != nil {
				return err
			}
			if o.namespaceMode {
				return o.runNamespace(cmd.Context(), f)
			}
			return o.Run(cmd.Context(), f)
		},
	}
	o.Flags(cmd)
	if action == "snapshot" {
		cmd.Use = "snapshot NAMESPACE/POD [--context NAME | --cluster ALIAS]"
	} else {
		cmd.Flags().Lookup("namespace").Usage = "Namespace; without a Pod argument, target every eligible Pod in this namespace"
	}
	cmd.Flags().BoolVar(&o.DryRun, "dry-run", false, "Server-side dry-run only; create no operation")
	cmd.Flags().BoolVar(&o.Wait, "wait", true, "Wait for completion (false still submits an operation)")
	cmd.Flags().DurationVar(&o.Timeout, "timeout", o.Timeout, "Wait limit (whole batch for namespace mode); timeout does not cancel submitted controller operations")
	cmd.Flags().BoolVar(&o.Safe, "safe", false, "Add server dry-run and repeat preflight before submission; identity, protocol and hold guards always apply")
	if action == "snapshot" {
		cmd.Flags().BoolVar(&o.DownloadSAS, "download-sas", false, "Return a sensitive ten-minute read/list SAS for the entire snapshot container (requires --output json and operator Azure login)")
	}
	return cmd
}

func (o *ActionOptions) Validate() error {
	if o.Timeout < time.Second || o.Timeout > 30*time.Minute {
		return errors.New("--timeout must be 1s..30m")
	}
	return nil
}

func (o *ActionOptions) Run(ctx context.Context, f *command.Factory) error {
	if o.DownloadSAS && (o.DryRun || !o.Wait || f.Output != "json") {
		return errors.New("--download-sas requires a completed snapshot: --wait=true, --output json, and no --dry-run")
	}
	client, pod, err := o.Resolve(ctx, f)
	if err != nil {
		return err
	}
	return o.runPod(ctx, f, client, pod)
}

func (o *ActionOptions) runPod(ctx context.Context, f *command.Factory, client *kube.Client, pod kube.Pod) error {
	preflight, err := lifecycle.Inspect(ctx, client, pod)
	if err != nil {
		return err
	}
	op, err := lifecycle.NewOperation(pod, o.Action)
	if err != nil {
		return err
	}
	o.operationName = op.Metadata.Name
	if o.onOperation != nil {
		o.onOperation(op)
	}
	fmt.Fprintf(f.ErrOut, "%s %s/%s (UID %s)\n", o.Action, pod.Metadata.Namespace, pod.Metadata.Name, pod.Metadata.UID)
	fmt.Fprintf(f.ErrOut, "Operation name: %s\n", op.Metadata.Name)
	if o.Action == "pause" {
		fmt.Fprintln(f.ErrOut, "Pause has no expiry. Resume explicitly.")
	}
	if o.Action == "snapshot" {
		fmt.Fprintln(f.ErrOut, "The in-cluster controller uploads checkpoint.img, pages.img, pages_meta.img and manifest.json to configured Azure Blob storage using Workload Identity. No files are uploaded by this CLI.")
		fmt.Fprintln(f.ErrOut, "Output is the upload receipt and artifact locations, not the snapshot payload. Guest state is sensitive.")
	}
	receipt, err := lifecycle.Submit(ctx, client, pod, preflight, op, o.DryRun, o.Safe)
	if err != nil {
		fmt.Fprintf(f.ErrOut, "Inspect: sj operation %s -n %s (use the same context/kubeconfig selection)\n", op.Metadata.Name, op.Metadata.Namespace)
		return err
	}
	if o.DryRun {
		fmt.Fprintln(f.ErrOut, "Dry-run passed; no operation created.")
		return printJSON(f, receipt.Request())
	}
	if !o.Wait {
		if f.Output == "json" {
			return printJSON(f, receipt)
		}
		fmt.Fprintf(f.Out, "Submitted %s; inspect with sj operation %s -n %s using the same context/kubeconfig selection\n", receipt.Metadata.Name, receipt.Metadata.Name, receipt.Metadata.Namespace)
		return nil
	}
	wait, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	result, err := lifecycle.Wait(wait, client, receipt)
	if err != nil {
		return err
	}
	current, err := client.WorkloadPod(ctx, pod.Metadata.Namespace, pod.Metadata.Name, pod.Metadata.UID)
	if err != nil {
		return fmt.Errorf("operation completed, but current Pod state is unverified: %w", err)
	}
	control, err := lifecycle.ReadControl(ctx, client, current)
	if err != nil {
		return fmt.Errorf("operation completed; fresh runtime state unavailable: %w", err)
	}
	if err = lifecycle.Check(control, current, "status", time.Now()); err != nil {
		return fmt.Errorf("operation completed; runtime confirmation is uncertain: %w", err)
	}
	expected := "running"
	if o.Action == "pause" {
		expected = "paused"
	}
	if control.Status.Runtime.State != expected {
		return fmt.Errorf("operation completed, but sandbox is %s; inspect its holds (no automatic retry)", control.Status.Runtime.State)
	}
	if o.Action == "snapshot" {
		if _, ok := result.Status.Result["snapshot"].(map[string]any); !ok {
			return errors.New("snapshot completed without a manifest result; inspect the operation")
		}
	}
	if f.Output == "json" {
		if o.DownloadSAS {
			return printSnapshotDownload(ctx, f, client, result, map[string]any{"operation": result, "control": control})
		}
		return printJSON(f, map[string]any{"operation": result, "control": control})
	}
	fmt.Fprintf(f.Out, "%s: Succeeded; sandbox %s\n", result.Metadata.Name, control.Status.Runtime.State)
	if o.Action == "snapshot" {
		return printJSON(f, result.Status.Result)
	}
	return nil
}

func newStatus(f *command.Factory) *cobra.Command {
	o := &TargetOptions{}
	cmd := &cobra.Command{
		Use: "status NAMESPACE/POD [--context NAME | --cluster ALIAS]", Short: "Read fresh sandbox runtime state and holds", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.Complete(args[0]); err != nil {
				return err
			}
			client, pod, err := o.Resolve(cmd.Context(), f)
			if err != nil {
				return err
			}
			preflight, err := lifecycle.Inspect(cmd.Context(), client, pod)
			if err != nil {
				return err
			}
			if err = printJSON(f, preflight.Control); err != nil {
				return err
			}
			return lifecycle.Check(preflight.Control, pod, "status", time.Now())
		},
	}
	o.Flags(cmd)
	return cmd
}

func newOperation(f *command.Factory) *cobra.Command {
	var ns string
	var downloadSAS bool
	cmd := &cobra.Command{
		Use:   "operation NAME --namespace NAMESPACE [--context NAME | --cluster ALIAS]",
		Short: "Read an existing operation after interruption; never resubmit", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if downloadSAS && f.Output != "json" {
				return errors.New("--download-sas requires --output json")
			}
			if !kube.ValidName(args[0]) || !kube.ValidNamespace(ns) {
				return errors.New("provide a valid operation name and --namespace")
			}
			client, err := f.Client(cmd.Context())
			if err != nil {
				return err
			}
			var operation lifecycle.Operation
			if err = client.Read(cmd.Context(), lifecycle.API+"/namespaces/"+ns+"/sandboxoperations/"+args[0], &operation); err != nil {
				return err
			}
			if operation.Metadata.Name != args[0] || operation.Metadata.Namespace != ns {
				return errors.New("operation identity mismatch")
			}
			if downloadSAS {
				if operation.Status.Phase != "Succeeded" || operation.Spec.Action != "snapshot" {
					return errors.New("download SAS requires a successfully uploaded snapshot")
				}
				return printSnapshotDownload(cmd.Context(), f, client, operation, map[string]any{"operation": operation})
			}
			if err = printJSON(f, operation); err != nil {
				return err
			}
			if operation.Status.Phase == "Failed" {
				return errors.New("operation failed; inspect the reported status")
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&ns, "namespace", "n", "", "Operation namespace (required)")
	cmd.Flags().BoolVar(&downloadSAS, "download-sas", false, "Mint fresh read/list container SAS for an existing completed snapshot (requires --output json)")
	return cmd
}
