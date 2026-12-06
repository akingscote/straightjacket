package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/akingscote/straightjacket/cli/pkg/command"
	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

type snapshotDownloadReceipt struct {
	Operation lifecycle.Operation `json:"operation"`
	Download  snapshotDownload    `json:"download"`
}

func newDownload(f *command.Factory) *cobra.Command {
	group := &cobra.Command{Use: "download", Short: "Download existing evidence without creating a snapshot"}
	var receipt, directory string
	snapshot := &cobra.Command{
		Use:   "snapshot --receipt FILE [--directory PATH]",
		Short: "Download and verify all four snapshot blobs using the saved SAS; no Azure login or cluster connection",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if receipt == "" {
				return errors.New("--receipt is required")
			}
			if directory == "" {
				directory = filepath.Dir(receipt)
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Minute)
			defer cancel()
			client := &http.Client{
				Timeout: 15 * time.Minute,
				CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			path, err := downloadSnapshot(ctx, receipt, directory, client)
			if err != nil {
				return err
			}
			if f.Output == "json" {
				return printJSON(f, map[string]any{"directory": path, "verified": true,
					"files": []string{"checkpoint.img", "pages.img", "pages_meta.img", "manifest.json"}})
			}
			fmt.Fprintf(f.Out, "Downloaded and verified checkpoint.img, pages.img, pages_meta.img and manifest.json in %s\n", path)
			return nil
		},
	}
	snapshot.Flags().StringVar(&receipt, "receipt", "", "Private JSON receipt containing operation and download.snapshot_url")
	snapshot.Flags().StringVar(&directory, "directory", "", "Private destination (default: receipt directory); existing artifacts are never overwritten")
	group.AddCommand(snapshot)
	return group
}

func privatePath(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) || info.Mode().Perm()&0077 != 0 ||
		info.Mode()&os.ModeSymlink != 0 || info.IsDir() != directory ||
		(!directory && !info.Mode().IsRegular()) {
		return errors.New("receipt and destination must be private, owned by this user, and not symbolic links")
	}
	return nil
}

func downloadSnapshot(ctx context.Context, receiptPath, directory string, client *http.Client) (destination string, resultErr error) {
	guardedClient := *client
	guardedClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	client = &guardedClient
	if err := privatePath(receiptPath, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("snapshot receipt %q does not exist; save JSON from sj snapshot --download-sas --output json or sj operation NAME -n NAMESPACE --download-sas --output json first. Destination folders are created automatically; an existing SAS receipt is required", receiptPath)
		}
		return "", err
	}
	file, err := os.Open(receiptPath)
	if err != nil {
		return "", err
	}
	data, readErr := io.ReadAll(io.LimitReader(file, (4<<20)+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) > 4<<20 {
		return "", errors.New("cannot read a bounded snapshot receipt")
	}
	var receipt snapshotDownloadReceipt
	if err = json.Unmarshal(data, &receipt); err != nil {
		return "", errors.New("invalid snapshot receipt JSON")
	}
	manifest, err := snapshotInventory(receipt.Operation)
	if err != nil {
		return "", err
	}
	base, err := url.Parse(receipt.Download.SnapshotURL)
	expected := manifest.Artifact.Endpoint + "/" + manifest.Artifact.Container + "/" + manifest.Artifact.Prefix + "/"
	if err != nil || base.User != nil || base.Fragment != "" || base.RawPath != "" ||
		base.Scheme+"://"+base.Host+base.Path != expected {
		return "", errors.New("snapshot download URL does not match the receipt's Azure Blob location")
	}
	query, err := url.ParseQuery(base.RawQuery)
	if err != nil || query.Get("sr") != "c" || query.Get("sp") != "rl" ||
		query.Get("spr") != "https" || query.Get("sig") == "" || query.Get("skoid") == "" {
		return "", errors.New("receipt lacks an HTTPS-only user-delegation read/list container SAS; refresh it with sj operation --download-sas")
	}
	for _, values := range query {
		if len(values) != 1 {
			return "", errors.New("ambiguous SAS parameters in receipt")
		}
	}
	expiry, err := time.Parse(time.RFC3339, query.Get("se"))
	if err != nil || !time.Now().Before(expiry) {
		return "", errors.New("snapshot SAS expired or invalid; refresh the existing operation with --download-sas, do not create another snapshot")
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		return "", err
	}
	if err = os.MkdirAll(directory, 0700); err != nil {
		return "", err
	}
	if err = privatePath(directory, true); err != nil {
		return "", err
	}
	names := []string{"checkpoint.img", "pages.img", "pages_meta.img", "manifest.json"}
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(directory, name)); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return "", err
			}
			return "", fmt.Errorf("%s already exists; choose a fresh private destination (no overwrite)", name)
		}
	}
	stage, err := os.MkdirTemp(directory, ".sj-download-")
	if err != nil {
		return "", err
	}
	defer func() {
		// Only files created by this invocation are removed; final evidence stays intact.
		if err := os.RemoveAll(stage); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("download staging cleanup failed: %w", err))
		}
	}()
	response, err := snapshotGET(ctx, client, base, "manifest.json")
	if err != nil {
		return "", err
	}
	manifestBytes, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	closeErr = response.Body.Close()
	if readErr != nil || closeErr != nil || len(manifestBytes) > 1<<20 {
		return "", errors.New("failed to read the bounded uploaded manifest; URL withheld")
	}
	var uploaded map[string]any
	if json.Unmarshal(manifestBytes, &uploaded) != nil ||
		!reflect.DeepEqual(uploaded, receipt.Operation.Status.Result["snapshot"]) {
		return "", errors.New("uploaded manifest does not match the operation receipt")
	}
	if err = os.WriteFile(filepath.Join(stage, "manifest.json"), manifestBytes, 0600); err != nil {
		return "", err
	}
	for _, item := range manifest.Artifact.Files {
		response, err := snapshotGET(ctx, client, base, item.Name)
		if err != nil {
			return "", err
		}
		err = saveSnapshotBlob(response, filepath.Join(stage, item.Name), item.Bytes, item.SHA256)
		if err != nil {
			return "", fmt.Errorf("%s: %w", item.Name, err)
		}
	}
	for _, name := range names {
		if err = os.Link(filepath.Join(stage, name), filepath.Join(directory, name)); err != nil {
			return "", fmt.Errorf("could not publish %s; any already-published files are retained, and no existing file was overwritten: %w", name, err)
		}
	}
	return directory, nil
}

func snapshotGET(ctx context.Context, client *http.Client, base *url.URL, name string) (*http.Response, error) {
	target := *base
	target.Path += name
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, errors.New("cannot construct snapshot download request")
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("download cancelled: %w", ctx.Err())
		}
		return nil, fmt.Errorf("%s download failed: network/TLS request error (SAS URL withheld); private endpoints require a reachable network route", name)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, fmt.Errorf("%s download returned HTTP %d; check SAS expiry, permissions and storage network access (URL withheld)", name, response.StatusCode)
	}
	return response, nil
}

func saveSnapshotBlob(response *http.Response, path string, size int64, expectedHash string) (resultErr error) {
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, errors.New("Blob response cleanup failed (SAS URL withheld)"))
		}
	}()
	if response.ContentLength >= 0 && response.ContentLength != size {
		return errors.New("Blob content length differs from the manifest")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	count, transferErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, size+1))
	syncErr := file.Sync()
	closeErr := file.Close()
	if transferErr != nil {
		return errors.New("transfer/write failed; incomplete evidence was not published (SAS URL withheld)")
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	if count != size || !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expectedHash) {
		return errors.New("downloaded bytes or SHA-256 do not match the manifest")
	}
	return nil
}
