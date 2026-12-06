package cmd

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
)

func newPcapStart(f *command.Factory, name string) *cobra.Command {
	var node, nodeUID string
	var duration time.Duration
	var maxMiB int
	var sensitive, nodeWide bool
	start := &cobra.Command{
		Use: name + " [--context NAME | --cluster ALIAS] --node NAME", Short: "Capture in the foreground until duration, Ctrl+C or explicit stop",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !kube.ValidName(node) || !sensitive || !nodeWide || maxMiB < 1 || maxMiB > 1024 {
				return errors.New("provide --node, --acknowledge-node-wide, --acknowledge-sensitive and --max-mib 1..1024")
			}
			if err := durationValid(duration); err != nil {
				return err
			}
			client, err := f.Client(cmd.Context())
			if err != nil {
				return err
			}
			args := []string{"start", "--cluster-uid", client.Cluster.UID,
				"--context", client.Cluster.Context,
				"--server", client.Cluster.Server, "--node", node,
				"--duration", strconv.Itoa(int(duration.Seconds())), "--max-mib", strconv.Itoa(maxMiB),
				"--acknowledge-node-wide", "--acknowledge-sensitive"}
			if client.Cluster.Kubeconfig != "" {
				args = append(args, "--kubeconfig", client.Cluster.Kubeconfig)
			}
			if nodeUID != "" {
				args = append(args, "--node-uid", nodeUID)
			}
			argv, err := f.Adapter("node-pcap", args...)
			if err != nil {
				return err
			}
			fmt.Fprintln(f.ErrOut, "NODE-WIDE capture: platform and other workload traffic may be recorded. Wait for capturing acknowledgement; retain the session ID. This does not start/stop sandbox collectors.")
			return f.Runner.Stream(cmd.Context(), argv, f.Out, f.ErrOut)
		},
	}
	start.Flags().StringVar(&node, "node", "", "One exact gVisor-enabled workload node")
	start.Flags().StringVar(&nodeUID, "node-uid", "", "Optional expected node UID")
	start.Flags().DurationVar(&duration, "duration", 5*time.Minute, "Bounded capture duration, 1s..15m")
	start.Flags().IntVar(&maxMiB, "max-mib", 128, "Packet-record budget, 1..1024 MiB, plus bounded control metadata")
	start.Flags().BoolVar(&sensitive, "acknowledge-sensitive", false, "Acknowledge raw sensitive packet content")
	start.Flags().BoolVar(&nodeWide, "acknowledge-node-wide", false, "Acknowledge all host-netns interfaces, not just one Pod")
	return start
}

func newStart(f *command.Factory) *cobra.Command {
	group := &cobra.Command{Use: "start", Short: "Start an explicitly selected capture"}
	group.AddCommand(newPcapStart(f, "pcap"))
	return group
}

func newPcap(f *command.Factory) *cobra.Command {
	group := &cobra.Command{
		Use: "pcap", Short: "Explicit on-demand node-wide capture sessions",
		Long: "Separate from continuous sandbox packet collection. A selected workload node's host-network interfaces include platform and other workload traffic. No arbitrary interface, filter, path or host command is accepted.",
	}
	group.AddCommand(newPcapStart(f, "start"))
	for _, operation := range []string{"stop", "status"} {
		op := operation
		group.AddCommand(&cobra.Command{
			Use: op + " SESSION [--context NAME | --cluster ALIAS]", Short: op + " one exact operator-owned capture session",
			Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, values []string) error {
				if !captureID.MatchString(values[0]) {
					return errors.New("provide the exact printed node capture session ID")
				}
				client, err := f.Client(cmd.Context())
				if err != nil {
					return err
				}
				options := []string{op, "--cluster-uid", client.Cluster.UID, "--session", values[0]}
				if op == "stop" {
					options = append(options, "--context", client.Cluster.Context, "--server", client.Cluster.Server)
					if client.Cluster.Kubeconfig != "" {
						options = append(options, "--kubeconfig", client.Cluster.Kubeconfig)
					}
				}
				argv, err := f.Adapter("node-pcap", options...)
				if err != nil {
					return err
				}
				return f.Runner.Stream(cmd.Context(), argv, f.Out, f.ErrOut)
			},
		})
	}
	return group
}
