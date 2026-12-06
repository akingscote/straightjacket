package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/akingscote/straightjacket/cli/pkg/command"
)

var captureID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func newExport(f *command.Factory) *cobra.Command {
	group := &cobra.Command{Use: "export", Short: "Export retained evidence without starting collection"}
	var file, broker, session string
	var after, through int64
	var sensitive bool
	var timeout time.Duration
	pcap := &cobra.Command{
		Use:   "pcap [--context NAME | --cluster ALIAS] --file PATH (--broker-id ID --after SEQUENCE | --session ID)",
		Short: "Export PCAP plus capture-point, identity and loss metadata",
		Long:  "Exports existing sandbox packet replay or an explicit completed node capture. Does not start or stop collectors. The .metadata.jsonl sidecar preserves provenance and loss; successful export is not a lossless-capture claim.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(file) == "" || file == "-" || !sensitive {
				return errors.New("provide --file PATH and --acknowledge-sensitive")
			}
			if err := durationFlagValid(timeout, "--timeout"); err != nil {
				return err
			}
			node := session != ""
			if node {
				if !captureID.MatchString(session) || broker != "" || cmd.Flags().Changed("after") || cmd.Flags().Changed("through") {
					return errors.New("--session requires one node capture ID and cannot be combined with broker cursors")
				}
			} else if !captureID.MatchString(broker) || !cmd.Flags().Changed("after") || after < 0 ||
				(cmd.Flags().Changed("through") && through < after) {
				return errors.New("provide --broker-id and explicit nonnegative --after; --through must be >= --after")
			}
			path, err := filepath.Abs(file)
			if err != nil {
				return err
			}
			metadata := path + ".metadata.jsonl"
			for _, name := range []string{path, path + ".partial", metadata, metadata + ".partial"} {
				if _, err := os.Lstat(name); err == nil {
					return fmt.Errorf("refusing to overwrite %s", name)
				} else if !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
			client, err := f.Client(cmd.Context())
			if err != nil {
				return err
			}
			task := "network-telemetry"
			options := []string{"export-pcap", "--cluster-uid", client.Cluster.UID,
				"--broker-id", broker, "--after", strconv.FormatInt(after, 10),
				"--output", path, "--metadata-output", metadata}
			if node {
				task = "node-pcap"
				options = []string{"export", "--cluster-uid", client.Cluster.UID,
					"--session", session, "--output", path, "--metadata-output", metadata}
			} else if cmd.Flags().Changed("through") {
				options = append(options, "--through", strconv.FormatInt(through, 10))
			}
			argv, err := f.Adapter(task, options...)
			if err != nil {
				return err
			}
			fmt.Fprintln(f.ErrOut, "Sensitive PCAP and metadata. No collection is started; partial files remain on failure.")
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			return f.Runner.Stream(ctx, argv, f.Out, f.ErrOut)
		},
	}
	pcap.Flags().StringVar(&file, "file", "", "New PCAP file; writes PATH.metadata.jsonl beside it")
	pcap.Flags().StringVar(&broker, "broker-id", "", "Expected sandbox-replay broker identity")
	pcap.Flags().Int64Var(&after, "after", 0, "Exclusive sandbox replay cursor (must be explicit)")
	pcap.Flags().Int64Var(&through, "through", 0, "Inclusive sandbox replay cursor; default is current head")
	pcap.Flags().StringVar(&session, "session", "", "Completed on-demand node capture ID")
	pcap.Flags().BoolVar(&sensitive, "acknowledge-sensitive", false, "Acknowledge sensitive packet payloads")
	pcap.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "Export deadline, 1s..15m")
	group.AddCommand(pcap)
	return group
}
