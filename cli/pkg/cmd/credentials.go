package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/credentials"
)

func newCredentials(f *command.Factory) *cobra.Command {
	group := &cobra.Command{
		Use: "credentials", Short: "Configure platform-side credential injection",
		Long: "Configure an exact HTTPS origin using a pre-existing platform Secret reference. --transparent uses Cilium's TLS-inspection path with original workload URLs; otherwise use the legacy explicit gateway. Secret values are never accepted, read or printed.",
	}
	var route credentials.Route
	var selector string
	var apply, render bool
	configure := &cobra.Command{
		Use:   "configure [--context NAME | --cluster ALIAS] --namespace NAMESPACE --selector KEY=VALUE --upstream HOST --path PREFIX --secret NAME",
		Short: "Dry-run scoped credential resources; add --apply to write",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			route.Labels, err = credentials.ParseLabels(selector)
			if err != nil {
				return err
			}
			if route.Transparent && route.TLSSecret == "" {
				route.TLSSecret = "lab-proxy-tls"
			}
			if err = route.Validate(); err != nil {
				return err
			}
			if render && apply {
				return errors.New("--render and --apply cannot be combined")
			}
			if render {
				return printJSON(f, route.Documents())
			}
			client, err := f.Client(cmd.Context())
			if err != nil {
				return err
			}
			plan, err := credentials.Prepare(cmd.Context(), client, route)
			if err != nil {
				return err
			}
			for _, line := range credentials.Summary(plan) {
				fmt.Fprintln(f.ErrOut, line)
			}
			fmt.Fprintln(f.ErrOut, "Secret readiness, certificate hostname coverage and provider authorization are not verified.")
			if route.Transparent {
				fmt.Fprintln(f.ErrOut, "One transparent Cilium policy; original HTTPS URLs retained. Do not disable Hubble redaction or enable full-body capture while this binding exists.")
			} else {
				fmt.Fprintln(f.ErrOut, "Five fixed resources; Cilium allows are additive.")
			}
			if !apply {
				if f.Output == "json" {
					return printJSON(f, plan)
				}
				fmt.Fprintln(f.Out, "Dry-run passed. Rerun with --apply to create/replace the reviewed binding.")
				return nil
			}
			result, err := credentials.Apply(cmd.Context(), client, plan)
			if printErr := printJSON(f, result); printErr != nil {
				return printErr
			}
			if err != nil {
				return fmt.Errorf("credential route stopped after %d completed writes; no rollback: %w", len(result.Applied), err)
			}
			fmt.Fprintln(f.ErrOut, "Credential resources written. Verify policy realization, TLS and Secret consumption before use.")
			return nil
		},
	}
	flags := configure.Flags()
	flags.StringVarP(&route.CallerNamespace, "namespace", "n", "", "Existing restricted caller namespace")
	flags.StringVar(&selector, "selector", "", "Exact application labels, e.g. app=worker")
	flags.StringVar(&route.Upstream, "upstream", "", "One exact HTTPS upstream hostname")
	flags.StringVar(&route.Path, "path", "", "Explicit HTTP path prefix")
	flags.StringSliceVar(&route.Methods, "method", []string{"POST"}, "Allowed HTTP methods")
	flags.StringVar(&route.Secret, "secret", "", "Existing Secret in straightjacket-system with credential key")
	flags.StringVar(&route.Header, "header", "Authorization", "Header to overwrite from the Secret")
	flags.BoolVar(&route.Transparent, "transparent", false, "Inject on the original HTTPS destination through Cilium TLS inspection")
	flags.StringVar(&route.TLSSecret, "tls-secret", "", "Platform TLS Secret covering the upstream (transparent default: lab-proxy-tls)")
	flags.BoolVar(&apply, "apply", false, "Explicitly write after dry-run/revalidation; partial writes remain")
	flags.BoolVar(&render, "render", false, "Print non-secret manifests offline; no validation against a cluster")
	status := &cobra.Command{Use: "status [--context NAME | --cluster ALIAS]", Short: "Check the fixed gateway's readiness without reading Secrets", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.Client(cmd.Context())
			if err != nil {
				return err
			}
			var resources map[string]credentials.Version
			if route.Transparent {
				resources, err = credentials.TransparentReady(cmd.Context(), client, route)
			} else {
				resources, err = credentials.Ready(cmd.Context(), client)
			}
			if err != nil {
				return err
			}
			return printJSON(f, map[string]any{"ready": true, "secret_values_read": false, "resources": resources,
				"note": "Platform readiness only; route/Secret consumption and provider authorization are not verified."})
		},
	}
	status.Flags().BoolVar(&route.Transparent, "transparent", false, "Check Cilium SDS and verified safe Hubble redaction instead of the legacy gateway")
	group.AddCommand(configure, status, newCredentialApplyReviewed(f))
	return group
}

func newCredentialApplyReviewed(f *command.Factory) *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use: "apply-reviewed --plan-file FILE", Args: cobra.NoArgs,
		Short: "Apply an unexpired transparent credential review after full revalidation",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if path == "" {
				return errors.New("--plan-file is required")
			}
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			defer file.Close()
			info, err := file.Stat()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return errors.New("review must be a regular JSON file")
			}
			data, err := io.ReadAll(io.LimitReader(file, 1_048_577))
			if err != nil {
				return err
			}
			if len(data) > 1_048_576 {
				return errors.New("credential review exceeds 1 MiB")
			}
			var plan credentials.Plan
			decoder := json.NewDecoder(bytes.NewReader(data))
			decoder.DisallowUnknownFields()
			if err = decoder.Decode(&plan); err != nil {
				return fmt.Errorf("invalid credential review: %w", err)
			}
			if err = decoder.Decode(new(any)); err != io.EOF {
				return errors.New("credential review must contain exactly one JSON object")
			}
			if !plan.Route.Transparent {
				return errors.New("apply-reviewed accepts transparent credential plans only")
			}
			client, err := f.Client(cmd.Context())
			if err != nil {
				return err
			}
			result, err := credentials.Apply(cmd.Context(), client, plan)
			if outputErr := printJSON(f, result); outputErr != nil {
				return outputErr
			}
			return err
		},
	}
	cmd.Flags().StringVar(&path, "plan-file", "", "JSON review emitted by configure --transparent --output json")
	return cmd
}
