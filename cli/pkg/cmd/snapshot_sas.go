package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

type snapshotDownload struct {
	ContainerURL string `json:"container_url"`
	SnapshotURL  string `json:"snapshot_url"`
	ExpiresAt    string `json:"expires_at"`
	Permissions  string `json:"permissions"`
	Scope        string `json:"scope"`
	Warning      string `json:"warning"`
}

type snapshotManifest struct {
	Operation struct {
		UID string `json:"uid"`
	} `json:"operation"`
	Pod struct {
		Name, Namespace, UID string
	} `json:"pod"`
	Artifact struct {
		Endpoint, Container, Prefix string
		Files                       []struct {
			Name   string `json:"name"`
			Bytes  int64  `json:"bytes"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	} `json:"artifact"`
}

func snapshotInventory(operation lifecycle.Operation) (snapshotManifest, error) {
	var manifest snapshotManifest
	if operation.Status.Phase != "Succeeded" || operation.Spec.Action != "snapshot" {
		return manifest, errors.New("download requires a successfully uploaded snapshot")
	}
	encoded, err := json.Marshal(operation.Status.Result["snapshot"])
	if err != nil {
		return manifest, errors.New("invalid snapshot manifest")
	}
	if err = json.Unmarshal(encoded, &manifest); err != nil {
		return manifest, errors.New("invalid snapshot manifest")
	}
	artifact := manifest.Artifact
	parts := strings.Split(artifact.Prefix, "/")
	if len(parts) != 4 || parts[1] != operation.Metadata.Namespace || parts[2] != operation.Spec.PodUID ||
		parts[3] != operation.Metadata.UID || manifest.Operation.UID != operation.Metadata.UID ||
		manifest.Pod.UID != operation.Spec.PodUID || manifest.Pod.Namespace != operation.Metadata.Namespace ||
		manifest.Pod.Name != operation.Spec.PodName {
		return manifest, errors.New("snapshot manifest does not match the operation and Pod")
	}
	for _, part := range parts {
		if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`).MatchString(part) {
			return manifest, errors.New("invalid snapshot identity")
		}
	}
	if !regexp.MustCompile(`^https://[a-z0-9]{3,24}\.blob\.core\.windows\.net$`).MatchString(artifact.Endpoint) ||
		len(artifact.Container) < 3 || len(artifact.Container) > 63 ||
		!regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`).MatchString(artifact.Container) {
		return manifest, errors.New("invalid snapshot storage location")
	}
	expected := map[string]bool{"checkpoint.img": true, "pages.img": true, "pages_meta.img": true}
	var size int64
	for _, file := range artifact.Files {
		if !expected[file.Name] || file.Bytes <= 0 || file.Bytes > 32<<30 ||
			!regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(file.SHA256) {
			return manifest, errors.New("invalid snapshot artifact inventory")
		}
		delete(expected, file.Name)
		size += file.Bytes
	}
	if len(expected) != 0 || size > 32<<30 {
		return manifest, errors.New("incomplete or oversized snapshot artifact inventory")
	}
	return manifest, nil
}

func snapshotSAS(ctx context.Context, f *command.Factory, client *kube.Client, operation lifecycle.Operation) (snapshotDownload, error) {
	var result snapshotDownload
	manifest, err := snapshotInventory(operation)
	if err != nil {
		return result, err
	}
	var daemon struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name string `json:"name"`
						Env  []struct {
							Name, Value string
						} `json:"env"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err = client.Read(ctx, "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/sandbox-controller", &daemon); err != nil {
		return result, err
	}
	settings := map[string]string{}
	for _, container := range daemon.Spec.Template.Spec.Containers {
		if container.Name == "controller" {
			for _, entry := range container.Env {
				settings[entry.Name] = entry.Value
			}
		}
	}
	endpoint, container, subscription := settings["SNAPSHOT_STORAGE_ENDPOINT"], settings["SNAPSHOT_STORAGE_CONTAINER"], settings["SNAPSHOT_STORAGE_SUBSCRIPTION"]
	account := regexp.MustCompile(`^https://([a-z0-9]{3,24})\.blob\.core\.windows\.net$`).FindStringSubmatch(endpoint)
	if account == nil || len(container) < 3 || len(container) > 63 ||
		!regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`).MatchString(container) ||
		!regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(subscription) {
		return result, errors.New("invalid controller snapshot storage configuration")
	}
	parts := []string{client.Cluster.UID, operation.Metadata.Namespace, operation.Spec.PodUID, operation.Metadata.UID}
	artifact := manifest.Artifact
	if artifact.Endpoint != endpoint || artifact.Container != container || artifact.Prefix != strings.Join(parts, "/") {
		return result, errors.New("snapshot does not match the selected cluster, operation and configured storage")
	}
	azure, err := f.Azure(ctx)
	if err != nil {
		return result, err
	}
	common := []string{"--account-name", account[1], "--subscription", subscription, "--auth-mode", "login", "--only-show-errors"}
	show := append(append([]string{}, azure...), "storage", "blob", "show")
	show = append(show, common...)
	show = append(show, "--container-name", container, "--name", artifact.Prefix+"/manifest.json", "--output", "none")
	if _, err = f.Runner.Capture(ctx, show, nil); err != nil {
		return result, errors.New("completed manifest is not readable with this Azure login; check account-scoped Storage Blob Data Reader permission")
	}
	expiry := time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second)
	generate := append(append([]string{}, azure...), "storage", "container", "generate-sas")
	generate = append(generate, common...)
	generate = append(generate, "--name", container, "--permissions", "rl", "--https-only", "--expiry", expiry.Format(time.RFC3339), "--as-user", "--output", "tsv")
	token, err := f.Runner.Capture(ctx, generate, nil)
	if err != nil {
		return result, errors.New("Azure container SAS generation failed; check this login's user-delegation permission")
	}
	sas := strings.TrimSpace(string(token))
	values, err := url.ParseQuery(sas)
	if err != nil || len(sas) > 4096 || values.Get("sr") != "c" || values.Get("sp") != "rl" ||
		values.Get("spr") != "https" || values.Get("sig") == "" || values.Get("se") != expiry.Format(time.RFC3339) {
		return result, errors.New("Azure returned an invalid container SAS; token withheld")
	}
	for _, name := range []string{"skoid", "sktid", "skt", "ske", "sks", "skv", "sv"} {
		if values.Get(name) == "" {
			return result, errors.New("Azure did not return a user-delegation SAS; token withheld")
		}
	}
	for _, fields := range values {
		if len(fields) != 1 {
			return result, errors.New("Azure returned ambiguous SAS parameters; token withheld")
		}
	}
	base := endpoint + "/" + container
	return snapshotDownload{
		ContainerURL: base + "?" + sas,
		SnapshotURL:  base + "/" + artifact.Prefix + "/?" + sas,
		ExpiresAt:    expiry.Format(time.RFC3339),
		Permissions:  "rl",
		Scope:        "container",
		Warning:      "Sensitive ten-minute read/list credential for the ENTIRE container. The snapshot URL prefix selects downloads; it is not an authorization boundary.",
	}, nil
}

func printSnapshotDownload(ctx context.Context, f *command.Factory, client *kube.Client, operation lifecycle.Operation, output map[string]any) error {
	fmt.Fprintln(f.ErrOut, "Requesting a ten-minute read/list SAS for the ENTIRE snapshot container. Keep JSON output and URLs private.")
	download, err := snapshotSAS(ctx, f, client, operation)
	if err != nil {
		output["download_error"] = err.Error()
		if writeErr := printJSON(f, output); writeErr != nil {
			return writeErr
		}
		return fmt.Errorf("snapshot remains uploaded; SAS generation failed: %w. Retry sj operation %s -n %s --download-sas --output json with the same cluster selection, not another snapshot", err, operation.Metadata.Name, operation.Metadata.Namespace)
	}
	output["download"] = download
	return printJSON(f, output)
}
