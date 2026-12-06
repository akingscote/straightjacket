package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAliasPinsMetadataAndNeverResets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings", "config.json")
	cluster := Cluster{Context: "lab", Kubeconfig: "/private/workload.yaml", Server: "https://example.test", UID: "one"}
	if err := Add(path, "lab", cluster); err != nil {
		t.Fatal(err)
	}
	if err := Add(path, "lab", cluster); err != nil {
		t.Fatal(err)
	}
	next := cluster
	next.UID = "replaced"
	if err := Add(path, "lab", next); err == nil {
		t.Fatal("retargeted an existing alias")
	}
	value, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if value.Clusters["lab"] != cluster {
		t.Fatal("metadata changed")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("config permissions")
	}
	info, _ = os.Stat(filepath.Dir(path))
	if info.Mode().Perm() != 0700 {
		t.Fatal("directory permissions")
	}
}

func TestConfigRejectsSymlinksPermissionsAndUnknownFields(t *testing.T) {
	for _, scenario := range []string{"symlink", "permissions", "unknown", "trailing"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.json")
			data := `{"version":1,"clusters":{}}`
			if scenario == "unknown" {
				data = `{"version":1,"clusters":{},"token":"not-permitted"}`
			}
			if scenario == "trailing" {
				data += " {}"
			}
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if scenario == "permissions" {
				os.Chmod(path, 0644)
			}
			if scenario == "symlink" {
				link := filepath.Join(dir, "link")
				os.Symlink(path, link)
				path = link
			}
			if _, err := Load(path); err == nil {
				t.Fatal("unsafe config accepted")
			}
		})
	}
}
