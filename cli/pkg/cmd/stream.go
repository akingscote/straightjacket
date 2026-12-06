package cmd

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

// guardedStream rechecks cluster/Pod identity without taking ownership of collection.
func guardedStream(ctx context.Context, client *kube.Client, pod kube.Pod, containerID string, duration time.Duration, run func(context.Context) error) error {
	deadline, stop := context.WithTimeout(ctx, duration)
	defer stop()
	child, cancel := context.WithCancel(deadline)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(child) }()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			if errors.Is(deadline.Err(), context.DeadlineExceeded) && ctx.Err() == nil &&
				(err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				return nil
			}
			return err
		case <-ticker.C:
			current, err := client.WorkloadPod(child, pod.Metadata.Namespace, pod.Metadata.Name, pod.Metadata.UID)
			if err == nil && current.Spec.NodeName != pod.Spec.NodeName {
				err = errors.New("Pod node changed")
			}
			if err == nil && containerID != "" {
				found := false
				for _, status := range current.Status.ContainerStatuses {
					found = found || status.ContainerID == containerID
				}
				if !found {
					err = errors.New("container instance changed; reopen logs explicitly")
				}
			}
			if err != nil {
				cancel()
				cleanup := <-done
				if cleanup != nil && !errors.Is(cleanup, context.Canceled) && !errors.Is(cleanup, context.DeadlineExceeded) {
					return fmt.Errorf("stream identity/read failed (%v); cleanup: %w", err, cleanup)
				}
				if errors.Is(deadline.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
					return nil
				}
				return fmt.Errorf("stream stopped after identity/read failure: %w", err)
			}
		case <-deadline.Done():
			cancel()
			err := <-done
			if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return nil
		}
	}
}

func durationValid(duration time.Duration) error {
	return durationFlagValid(duration, "--duration")
}

func durationFlagValid(duration time.Duration, flag string) error {
	if duration < time.Second || duration > 15*time.Minute {
		return fmt.Errorf("%s must be 1s..15m", flag)
	}
	if duration%time.Second != 0 {
		return fmt.Errorf("%s must use whole seconds", flag)
	}
	return nil
}

func newLogs(f *command.Factory) *cobra.Command {
	o := &TargetOptions{}
	var container string
	var previous bool
	var tail int
	var duration time.Duration
	cmd := &cobra.Command{
		Use: "logs NAMESPACE/POD [--context NAME | --cluster ALIAS]", Short: "Follow application stdout/stderr (not Sentry diagnostics)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.Complete(args[0]); err != nil {
				return err
			}
			if err := durationValid(duration); err != nil {
				return err
			}
			if tail < 0 || tail > 10000 {
				return errors.New("--tail must be 0..10000")
			}
			client, pod, err := o.Resolve(cmd.Context(), f)
			if err != nil {
				return err
			}
			if container == "" {
				if len(pod.Spec.Containers) != 1 {
					return errors.New("Pod has multiple containers; choose --container NAME")
				}
				container = pod.Spec.Containers[0].Name
			}
			found, identity := false, ""
			for _, value := range pod.Spec.Containers {
				found = found || value.Name == container
			}
			for _, value := range pod.Status.ContainerStatuses {
				if value.Name == container {
					identity = value.ContainerID
				}
			}
			if !found || identity == "" {
				return errors.New("selected container is absent or has no runtime identity")
			}
			fmt.Fprintf(f.ErrOut, "Application logs: %s/%s/%s (Pod UID %s)\n", o.Namespace, o.PodName, container, pod.Metadata.UID)
			return guardedStream(cmd.Context(), client, pod, identity, duration, func(ctx context.Context) error {
				return client.Logs(ctx, pod, container, previous, tail, f.Out, f.ErrOut)
			})
		},
	}
	o.Flags(cmd)
	cmd.Flags().StringVarP(&container, "container", "c", "", "Container (required for multi-container Pods)")
	cmd.Flags().BoolVar(&previous, "previous", false, "Read previous container logs instead of following")
	cmd.Flags().IntVar(&tail, "tail", 100, "Initial log lines, 0..10000")
	cmd.Flags().DurationVar(&duration, "duration", 5*time.Minute, "Maximum stream duration, 1s..15m")
	return cmd
}

func newTrace(f *command.Factory) *cobra.Command {
	o := &TargetOptions{}
	var duration time.Duration
	var policy, sensitive, responseBodiesOnly bool
	var after int64
	var broker string
	cmd := &cobra.Command{
		Use:   "trace SOURCE NAMESPACE/POD [--context NAME | --cluster ALIAS]",
		Short: "Stream syscalls, runtime diagnostics, network, DNS, HTTP or packets",
		Long:  "Guest sources use the independent native adapter. Network sources subscribe to an existing broker; tracing does not start collectors. HTTP shows decoded header/body previews; --output json preserves raw chunks. HTTP/packets expose sensitive content.",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			source := args[0]
			if !map[string]bool{"syscalls": true, "runtime": true, "network": true, "dns": true, "http": true, "packets": true}[source] {
				return errors.New("source must be syscalls, runtime, network, dns, http or packets")
			}
			if err := o.Complete(args[1]); err != nil {
				return err
			}
			if err := durationValid(duration); err != nil {
				return err
			}
			if (source == "http" || source == "packets") && !sensitive {
				return errors.New("raw payloads may contain secrets; add --acknowledge-sensitive")
			}
			if responseBodiesOnly && (source != "http" || f.Output != "text") {
				return errors.New("--response-bodies-only requires trace http with --output text")
			}
			native := source == "syscalls" || source == "runtime"
			if policy && source != "syscalls" {
				return errors.New("--policy applies only to syscalls and starts no capture")
			}
			if cmd.Flags().Changed("after") && (after < 0 || native) {
				return errors.New("--after is a nonnegative network-broker cursor")
			}
			if broker != "" && native {
				return errors.New("--broker-id applies only to network sources")
			}
			client, pod, err := o.Resolve(cmd.Context(), f)
			if err != nil {
				return err
			}
			var argv []string
			if native {
				selected := "activity"
				if source == "runtime" {
					selected = "runtime"
				}
				op := "stream"
				if policy {
					op = "policy"
				}
				options := []string{"--context", client.Cluster.Context,
					"--server", client.Cluster.Server, "--namespace", o.Namespace, "--pod", o.PodName,
					"--pod-uid", pod.Metadata.UID, "--source", selected, "--duration", strconv.Itoa(int(duration.Seconds()))}
				if client.Cluster.Kubeconfig != "" {
					options = append(options, "--kubeconfig", client.Cluster.Kubeconfig)
				}
				argv, err = f.Adapter("telemetry", append(options, op)...)
			} else {
				options := []string{"follow", "--cluster-uid", client.Cluster.UID, "--namespace", o.Namespace, "--pod-uid", pod.Metadata.UID, "--source", source}
				if source == "http" && f.Output == "text" {
					options = append(options, "--format", "http-preview")
				}
				if responseBodiesOnly {
					options = append(options, "--response-bodies-only")
				}
				if cmd.Flags().Changed("after") {
					options = append(options, "--after", strconv.FormatInt(after, 10))
				}
				if broker != "" {
					options = append(options, "--broker-id", broker)
				}
				argv, err = f.Adapter("network-telemetry", options...)
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(f.ErrOut, "%s: %s/%s (UID %s). Ctrl+C stops only this consumer.\n", source, o.Namespace, o.PodName, pod.Metadata.UID)
			return guardedStream(cmd.Context(), client, pod, "", duration, func(ctx context.Context) error {
				return f.Runner.Stream(ctx, argv, f.Out, f.ErrOut)
			})
		},
	}
	o.Flags(cmd)
	cmd.Flags().DurationVar(&duration, "duration", 5*time.Minute, "Maximum stream duration, 1s..15m")
	cmd.Flags().BoolVar(&policy, "policy", false, "Inspect installed syscall policy without starting capture")
	cmd.Flags().BoolVar(&sensitive, "acknowledge-sensitive", false, "Acknowledge raw HTTP/packet content")
	cmd.Flags().BoolVar(&responseBodiesOnly, "response-bodies-only", false, "Show only HTTP response bodies and health/loss records; not a body-redaction guarantee")
	cmd.Flags().Int64Var(&after, "after", 0, "Replay after a saved network sequence (otherwise live-only)")
	cmd.Flags().StringVar(&broker, "broker-id", "", "Expected broker identity for replay")
	return cmd
}

func newCollect(f *command.Factory) *cobra.Command {
	var sources []string
	var sensitive, loopback, routing bool
	cmd := &cobra.Command{
		Use:   "collect [--context NAME | --cluster ALIAS]",
		Short: "Run independent network collectors until Ctrl+C",
		Long:  "Collects eligible workload Pods cluster-wide, not a selected Pod. One broker per cluster; reuse it for concurrent viewers. HTTP collection changes owned routing/labels and may interrupt connections. Never starts implicitly from trace.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(sources) == 0 {
				return errors.New("select at least one source")
			}
			seen := map[string]bool{}
			for _, source := range sources {
				if !map[string]bool{"network": true, "dns": true, "http": true, "packets": true}[source] || seen[source] {
					return errors.New("sources must be unique network,dns,http,packets values")
				}
				seen[source] = true
			}
			if !sensitive || ((seen["network"] || seen["dns"]) && !loopback) || (seen["http"] && !routing) {
				return errors.New("collection needs --acknowledge-sensitive; network/DNS also need --acknowledge-loopback; HTTP needs --acknowledge-http-routing")
			}
			client, err := f.Client(cmd.Context())
			if err != nil {
				return err
			}
			args := []string{"serve", "--context", client.Cluster.Context,
				"--server", client.Cluster.Server, "--cluster-uid", client.Cluster.UID}
			if client.Cluster.Kubeconfig != "" {
				args = append(args, "--kubeconfig", client.Cluster.Kubeconfig)
			}
			args = append(args, "--sources")
			args = append(args, sources...)
			args = append(args, "--acknowledge-sensitive-collection")
			if loopback {
				args = append(args, "--acknowledge-loopback")
			}
			if routing {
				args = append(args, "--acknowledge-http-routing")
			}
			argv, err := f.Adapter("network-telemetry", args...)
			if err != nil {
				return err
			}
			fmt.Fprintln(f.ErrOut, "Cluster-wide collection. Ctrl+C stops this service and cleans up its owned helpers; viewers are independent.")
			return f.Runner.Stream(cmd.Context(), argv, f.Out, f.ErrOut)
		},
	}
	cmd.Flags().StringSliceVar(&sources, "sources", []string{"network", "dns"}, "Sources: network,dns,http,packets")
	cmd.Flags().BoolVar(&sensitive, "acknowledge-sensitive", false, "Acknowledge sensitive cluster-wide collection")
	cmd.Flags().BoolVar(&loopback, "acknowledge-loopback", false, "Acknowledge other local OS users can access the Hubble tunnel")
	cmd.Flags().BoolVar(&routing, "acknowledge-http-routing", false, "Acknowledge HTTP capture routing/label changes")
	cmd.AddCommand(&cobra.Command{
		Use: "status [--context NAME | --cluster ALIAS]", Short: "Read the existing network broker's sources and replay counters",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.Client(cmd.Context())
			if err != nil {
				return err
			}
			args, err := f.Adapter("network-telemetry", "status", "--cluster-uid", client.Cluster.UID)
			if err != nil {
				return err
			}
			return f.Runner.Stream(cmd.Context(), args, f.Out, f.ErrOut)
		},
	})
	return cmd
}
