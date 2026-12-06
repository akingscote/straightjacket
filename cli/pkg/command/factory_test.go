package command

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstalledBinaryFindsRecordedRuntimeOutsideCheckout(t *testing.T) {
	repo := t.TempDir()
	for _, name := range []string{"mise.toml", "cli/go.mod", "runtime-telemetry/pyproject.toml"} {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := RuntimeRepository
	RuntimeRepository = repo
	t.Cleanup(func() { RuntimeRepository = old })
	t.Setenv("SJ_REPOSITORY", "")
	t.Chdir(t.TempDir())
	f := &Factory{}
	if got, err := f.Repo(); err != nil || got != repo {
		t.Fatal(got, err)
	}
	f.Repository = filepath.Join(repo, "missing")
	if _, err := f.Repo(); err == nil {
		t.Fatal("invalid explicit repository fell back to the recorded one")
	}
}

func TestRecordedMiseWorksWithoutShellActivation(t *testing.T) {
	directory := t.TempDir()
	recorded := filepath.Join(directory, "mise")
	if err := os.WriteFile(recorded, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	old := RuntimeMise
	RuntimeMise = recorded
	t.Cleanup(func() { RuntimeMise = old })
	t.Setenv("PATH", t.TempDir())
	if got, err := miseExecutable(); err != nil || got != recorded {
		t.Fatal(got, err)
	}
	t.Setenv("PATH", directory)
	RuntimeMise = filepath.Join(directory, "missing")
	if got, err := miseExecutable(); err != nil || got != recorded {
		t.Fatal("PATH should take precedence", got, err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := miseExecutable(); err == nil {
		t.Fatal("missing mise was accepted")
	}
	RuntimeMise = recorded
	if err := os.Chmod(recorded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := miseExecutable(); err == nil {
		t.Fatal("non-executable mise was accepted")
	}
}
