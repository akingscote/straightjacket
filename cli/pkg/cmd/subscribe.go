package cmd

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/config"
)

func newSubscribe(f *command.Factory) *cobra.Command {
	var directory string
	var sensitive, all, identities, raw, includeSandbox bool
	var signals []string
	cmd := &cobra.Command{
		Use:   "subscribe [--cluster ALIAS | --reader-dir PATH] --acknowledge-sensitive",
		Short: "Read committed signals directly from Kafka as JSON Lines",
		Long: "Each live subscription receives its own copy. Named groups resume from saved offsets; " +
			"replicas in the same group split work. Reads local profile metadata and Kafka, never Kubernetes. " +
			"Selectors are not access controls. Use --raw only for authorised payload processing.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !sensitive {
				return errors.New("Kafka records can contain sensitive payloads; add --acknowledge-sensitive")
			}
			if f.Context != "" || f.Kubeconfig != "" {
				return errors.New("subscribe does not use a Kubernetes context or kubeconfig")
			}
			if cmd.Flags().Changed("reader-dir") && !filepath.IsAbs(directory) {
				return errors.New("--reader-dir must be an absolute path")
			}
			args := []string{"--acknowledge-sensitive"}
			if f.Cluster != "" {
				file, err := f.ConfigFile()
				if err != nil {
					return err
				}
				aliases, err := config.Load(file)
				if err != nil {
					return err
				}
				cluster, ok := aliases.Clusters[f.Cluster]
				if !ok {
					return fmt.Errorf("unknown cluster alias %q; refusing to select a different reader", f.Cluster)
				}
				args = append(args, "--cluster-uid="+cluster.UID)
				if directory == "" {
					directory = filepath.Join(filepath.Dir(file), "signals", f.Cluster)
				}
			}
			if directory == "" {
				return errors.New("provide --cluster ALIAS or an absolute --reader-dir")
			}
			args = append(args, "--reader-dir", directory)
			for _, flag := range []string{"group", "workload", "namespace", "pod-uid", "container", "container-id", "sandbox-id", "gvisor", "scheme"} {
				if cmd.Flags().Changed(flag) {
					value, err := cmd.Flags().GetString(flag)
					if err != nil || strings.TrimSpace(value) == "" {
						return fmt.Errorf("--%s cannot be empty", flag)
					}
					args = append(args, "--"+flag+"="+value)
				}
			}
			for _, name := range signals {
				args = append(args, "--signal="+name)
			}
			if all {
				args = append(args, "--all")
			}
			if identities {
				args = append(args, "--identities")
			}
			if raw {
				args = append(args, "--raw")
			}
			if includeSandbox {
				args = append(args, "--include-sandbox")
			}
			argv, err := f.Adapter("subscribe", args...)
			if err != nil {
				return err
			}
			return f.Runner.Stream(cmd.Context(), argv, f.Out, f.ErrOut)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&directory, "reader-dir", "", "Private reader.json and mTLS directory (default: signals/ALIAS beside CLI config)")
	flags.BoolVar(&sensitive, "acknowledge-sensitive", false, "Acknowledge access to sensitive broker records")
	flags.BoolVar(&all, "all", false, "All records from the selected profile (default)")
	flags.BoolVar(&raw, "raw", false, "Include sensitive frames instead of metadata alone")
	flags.BoolVar(&identities, "identities", false, "Show workload and sandbox identities")
	flags.String("group", "", "Kafka group for resumable processing (omit for independent live viewing)")
	flags.StringArrayVar(&signals, "signal", nil, "Source to read; repeat for multiple sources")
	flags.String("scheme", "", "Web transport: http or https")
	flags.StringP("namespace", "n", "", "Exact workload namespace")
	flags.String("workload", "", "Workload NAMESPACE/POD")
	flags.String("pod-uid", "", "Exact Pod UID")
	flags.String("container", "", "Container name within --workload")
	flags.String("container-id", "", "Full containerd ID")
	flags.String("sandbox-id", "", "Full gVisor sandbox ID")
	flags.String("gvisor", "", "Alias for --sandbox-id")
	flags.BoolVar(&includeSandbox, "include-sandbox", false, "Include shared sandbox records for this container")
	cmd.MarkFlagsMutuallyExclusive("gvisor", "sandbox-id")
	return cmd
}
