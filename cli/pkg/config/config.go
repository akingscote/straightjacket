// Package config stores cluster metadata, never Kubernetes credentials.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var AliasPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type Cluster struct {
	Context    string `json:"context"`
	Kubeconfig string `json:"kubeconfig"`
	Server     string `json:"server"`
	UID        string `json:"clusterUID"`
}

type Config struct {
	Version  int                `json:"version"`
	Clusters map[string]Cluster `json:"clusters"`
}

func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "straightjacket", "config.json"), nil
}

func Load(path string) (Config, error) {
	value := Config{Version: 1, Clusters: map[string]Cluster{}}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 1<<20 {
		return value, fmt.Errorf("config must be a regular mode-0600 file no larger than 1 MiB: %s", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return value, err
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&value); err != nil {
		return value, fmt.Errorf("invalid CLI config: %w", err)
	}
	var extra any
	if err = decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return value, errors.New("config contains extra JSON")
	}
	if value.Version != 1 || value.Clusters == nil {
		return value, errors.New("unsupported CLI config version or missing clusters")
	}
	for alias, cluster := range value.Clusters {
		if !AliasPattern.MatchString(alias) || cluster.Context == "" ||
			!filepath.IsAbs(cluster.Kubeconfig) || cluster.UID == "" || cluster.Server == "" {
			return value, errors.New("invalid cluster metadata in CLI config")
		}
	}
	return value, nil
}

// Add is create-only: existing aliases never silently retarget another cluster.
func Add(path, alias string, cluster Cluster) error {
	if !AliasPattern.MatchString(alias) {
		return errors.New("alias must be lowercase letters, digits or hyphens, starting with a letter")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("config directory must be a real private mode-0700 directory")
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("config is locked; another setup may be running")
	}
	defer func() { lock.Close(); os.Remove(path + ".lock") }()
	value, err := Load(path)
	if err != nil {
		return err
	}
	if old, exists := value.Clusters[alias]; exists {
		if old == cluster {
			return nil
		}
		return errors.New("alias already exists with different metadata; choose a new alias")
	}
	value.Clusters[alias] = cluster
	file, err := os.CreateTemp(dir, ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err = json.NewEncoder(file).Encode(value); err == nil {
		err = file.Sync()
	}
	if closed := file.Close(); err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
