package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akingscote/straightjacket/cli/pkg/lifecycle"
)

type snapshotTransport func(*http.Request) (*http.Response, error)

func (fn snapshotTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func downloadFixture(t *testing.T) (string, snapshotDownloadReceipt, map[string][]byte) {
	t.Helper()
	directory := t.TempDir()
	data := map[string][]byte{}
	files := []any{}
	for _, name := range []string{"checkpoint.img", "pages.img", "pages_meta.img"} {
		data[name] = []byte(name + ":synthetic-marker")
		digest := sha256.Sum256(data[name])
		files = append(files, map[string]any{"name": name, "bytes": len(data[name]), "sha256": hex.EncodeToString(digest[:])})
	}
	receipt := snapshotDownloadReceipt{}
	receipt.Operation.Metadata.Name = "snapshot"
	receipt.Operation.Metadata.Namespace = "workloads"
	receipt.Operation.Metadata.UID = "operation"
	receipt.Operation.Spec = lifecycle.OperationSpec{Action: "snapshot", PodName: "probe", PodUID: "pod"}
	receipt.Operation.Status.Phase = "Succeeded"
	manifest := map[string]any{
		"operation": map[string]string{"uid": "operation"},
		"pod":       map[string]string{"name": "probe", "namespace": "workloads", "uid": "pod"},
		"artifact": map[string]any{"endpoint": "https://snapshotfixture.blob.core.windows.net",
			"container": "snapshots", "prefix": "cluster/workloads/pod/operation", "files": files},
	}
	receipt.Operation.Status.Result = map[string]any{"snapshot": manifest}
	query := url.Values{"sr": {"c"}, "sp": {"rl"}, "spr": {"https"}, "sig": {"DO-NOT-LOG"},
		"skoid": {"operator"}, "se": {time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)}}
	receipt.Download.SnapshotURL = "https://snapshotfixture.blob.core.windows.net/snapshots/cluster/workloads/pod/operation/?" + query.Encode()
	path := filepath.Join(directory, "receipt.json")
	writeDownloadReceipt(t, path, receipt)
	var err error
	data["manifest.json"], err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return path, receipt, data
}

func writeDownloadReceipt(t *testing.T, path string, receipt snapshotDownloadReceipt) {
	t.Helper()
	encoded, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotDownloadVerifiesFourFilesWithoutClusterOrAzureLogin(t *testing.T) {
	receipt, _, data := downloadFixture(t)
	directory := filepath.Join(t.TempDir(), "nested", "evidence")
	var calls []string
	client := &http.Client{Transport: snapshotTransport(func(request *http.Request) (*http.Response, error) {
		if request.Method != "GET" || request.URL.Scheme != "https" ||
			request.URL.Host != "snapshotfixture.blob.core.windows.net" ||
			request.Header.Get("Authorization") != "" || request.Header.Get("Accept-Encoding") != "identity" {
			t.Fatal("unexpected authenticated request", request.Method, request.URL.Host)
		}
		name := filepath.Base(request.URL.Path)
		calls = append(calls, name)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data[name])),
			ContentLength: int64(len(data[name])), Header: http.Header{}}, nil
	})}
	if _, err := downloadSnapshot(context.Background(), receipt, directory, client); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 4 || calls[0] != "manifest.json" {
		t.Fatal(calls)
	}
	info, err := os.Stat(directory)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("destination was not automatically created privately", err)
	}
	for name, expected := range data {
		path := filepath.Join(directory, name)
		actual, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatal(name, err)
		}

		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0600 {
			t.Fatal("evidence was not private")
		}
	}
	if _, err := downloadSnapshot(context.Background(), receipt, directory, client); err == nil || len(calls) != 4 {
		t.Fatal("existing evidence was overwritten or fetched again", err)
	}
}

func TestMissingReceiptDoesNotCreateFakeAuthorizationOrContactStorage(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "missing", "receipt.json")
	client := &http.Client{Transport: snapshotTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("missing receipt contacted storage")
		return nil, errors.New("unexpected request")
	})}
	_, err := downloadSnapshot(context.Background(), path, filepath.Join(root, "destination"), client)
	if err == nil || !strings.Contains(err.Error(), "existing SAS receipt is required") {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("created a receipt without authorization")
	}
}

func TestSnapshotDownloadRejectsTamperingRedirectsAndExpiry(t *testing.T) {
	for _, mode := range []string{"url", "expired", "manifest", "checksum", "oversize", "redirect", "forbidden", "network", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			path, receipt, data := downloadFixture(t)
			directory := filepath.Join(t.TempDir(), "evidence")
			switch mode {
			case "url":
				receipt.Download.SnapshotURL = strings.Replace(receipt.Download.SnapshotURL, "snapshotfixture.blob.core.windows.net", "other.invalid", 1)
			case "expired":
				u, _ := url.Parse(receipt.Download.SnapshotURL)
				q := u.Query()
				q.Set("se", "2000-01-01T00:00:00Z")
				u.RawQuery = q.Encode()
				receipt.Download.SnapshotURL = u.String()
			case "manifest":
				data["manifest.json"] = []byte(`{"artifact":"different"}`)
			case "checksum":
				data["pages.img"][0] ^= 1
			case "oversize":
				data["pages.img"] = append(data["pages.img"], 'x')
			case "symlink":
				if err := os.Symlink(t.TempDir(), directory); err != nil {
					t.Fatal(err)
				}
			}
			writeDownloadReceipt(t, path, receipt)
			calls := 0
			client := &http.Client{Transport: snapshotTransport(func(request *http.Request) (*http.Response, error) {
				calls++
				if request.URL.Host != "snapshotfixture.blob.core.windows.net" {
					t.Fatal("redirect forwarded the credential")
				}
				name := filepath.Base(request.URL.Path)
				status := 200
				headers := http.Header{}
				if mode == "redirect" {
					status = 302
					headers.Set("Location", "https://other.invalid/?sig=DO-NOT-LOG")
				}
				if mode == "forbidden" {
					status = 403
				}
				if mode == "network" {
					return nil, errors.New("request URL sig=DO-NOT-LOG")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(data[name])),
					ContentLength: -1, Header: headers}, nil
			})}
			_, err := downloadSnapshot(context.Background(), path, directory, client)
			if err == nil || strings.Contains(err.Error(), "DO-NOT-LOG") {
				t.Fatal("accepted bad evidence or exposed credential", err)
			}
			if (mode == "url" || mode == "expired" || mode == "symlink") && calls != 0 {
				t.Fatal("invalid input made a network request")
			}
			if mode == "redirect" && calls != 1 {
				t.Fatal("followed a redirect")
			}
			for name := range data {
				if _, err := os.Lstat(filepath.Join(directory, name)); !os.IsNotExist(err) {
					t.Fatal("unverified evidence was published", name, err)
				}
			}
		})
	}
}
