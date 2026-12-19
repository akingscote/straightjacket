// Package command owns injected dependencies shared by Cobra commands.
package command

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/akingscote/straightjacket/cli/pkg/config"
	"github.com/akingscote/straightjacket/cli/pkg/kube"
	"github.com/akingscote/straightjacket/cli/pkg/process"
)

type Factory struct {
	Out, ErrOut io.Writer
	Runner      process.Runner
	Cluster     string
	Context     string
	Kubeconfig  string
	ConfigPath  string
	Repository  string
	Output      string
}

// RuntimeRepository is recorded by the build task for installations on this host.
var RuntimeRepository string

// RuntimeMise preserves the build host's installation when shell activation is absent.
var RuntimeMise string

func miseExecutable() (string, error) {
	if path, err := exec.LookPath("mise"); err == nil {
		return path, nil
	}
	if filepath.IsAbs(RuntimeMise) {
		if info, err := os.Stat(RuntimeMise); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return RuntimeMise, nil
		}
	}
	return "", errors.New("mise was not found on PATH or at the recorded installation; install mise and rebuild with mise run sj-build")
}

func NewFactory(out, errOut io.Writer) *Factory {
	return &Factory{Out: out, ErrOut: errOut, Runner: process.Exec{}, Output: "text"}
}

func (f *Factory) ConfigFile() (string, error) {
	if f.ConfigPath != "" {
		return filepath.Abs(f.ConfigPath)
	}
	return config.DefaultPath()
}

func (f *Factory) Repo() (string, error) {
	start := f.Repository
	if start == "" {
		start = os.Getenv("SJ_REPOSITORY")
	}
	if start != "" {
		absolute, err := filepath.Abs(start)
		if err != nil {
			return "", err
		}
		if repository(absolute) {
			return absolute, nil
		}
		return "", errors.New("--repository must name a Straightjacket checkout with cli/ and runtime-telemetry/")
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if repository(dir) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			if RuntimeRepository != "" && repository(RuntimeRepository) {
				return RuntimeRepository, nil
			}
			return "", errors.New("runtime support files not found; rebuild with mise run sj-build or provide --repository")
		}
		dir = parent
	}
}

func repository(path string) bool {
	for _, file := range []string{"mise.toml", "cli/go.mod", "runtime-telemetry/pyproject.toml"} {
		if info, err := os.Stat(filepath.Join(path, file)); err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}

func (f *Factory) Base(ctx context.Context) ([]string, error) {
	return f.tool(ctx, "kubectl@1.36.0", "kubectl")
}

func (f *Factory) Azure(ctx context.Context) ([]string, error) {
	return f.tool(ctx, "azure-cli@2.73.0", "az")
}

func (f *Factory) tool(ctx context.Context, pin, name string) ([]string, error) {
	repo, err := f.Repo()
	if err != nil {
		return nil, err
	}
	mise, err := miseExecutable()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(repo, "cli")
	prefix := []string{mise, "-C", dir}
	// Match the fixed CLI manifest, not an operator-supplied executable.
	where, err := f.Runner.Capture(ctx, append(append([]string{}, prefix...), "where", pin), nil)
	if err != nil {
		return nil, fmt.Errorf("install CLI pins with mise run sj-setup: %w", err)
	}
	which, err := f.Runner.Capture(ctx, append(append([]string{}, prefix...), "which", name), nil)
	if err != nil {
		return nil, err
	}
	root, err := filepath.EvalSymlinks(strings.TrimSpace(string(where)))
	if err != nil {
		return nil, err
	}
	binary, err := filepath.EvalSymlinks(strings.TrimSpace(string(which)))
	if err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(root, binary)
	info, statErr := os.Stat(binary)
	if err != nil || !filepath.IsAbs(binary) || relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) ||
		statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return nil, fmt.Errorf("%s is outside the pinned mise installation", name)
	}
	return append(prefix, "exec", "--", binary), nil
}

func (f *Factory) Client(ctx context.Context) (*kube.Client, error) {
	var cluster config.Cluster
	if f.Cluster != "" {
		if f.Context != "" || f.Kubeconfig != "" {
			return nil, errors.New("--cluster cannot be combined with --context or --kubeconfig")
		}
		path, err := f.ConfigFile()
		if err != nil {
			return nil, err
		}
		settings, err := config.Load(path)
		if err != nil {
			return nil, err
		}
		var ok bool
		cluster, ok = settings.Clusters[f.Cluster]
		if !ok {
			return nil, fmt.Errorf("unknown cluster alias %q; refusing to fall back to the current context", f.Cluster)
		}
	} else {
		cluster.Context = f.Context
		if f.Kubeconfig != "" {
			path, err := filepath.Abs(f.Kubeconfig)
			if err != nil {
				return nil, err
			}
			cluster.Kubeconfig = path
		}
	}
	base, err := f.Base(ctx)
	if err != nil {
		return nil, err
	}
	base, err = kubeconfigEnvironment(base)
	if err != nil {
		return nil, err
	}
	if cluster.Context == "" {
		args := append([]string{}, base...)
		if cluster.Kubeconfig != "" {
			args = append(args, "--kubeconfig", cluster.Kubeconfig)
		}
		value, err := f.Runner.Capture(ctx, append(args, "config", "current-context"), nil)
		if err != nil {
			return nil, fmt.Errorf("resolve current Kubernetes context: %w", err)
		}
		cluster.Context = strings.TrimSpace(string(value))
		if cluster.Context == "" {
			return nil, errors.New("no current Kubernetes context; select one or pass --context")
		}
	}
	client := kube.New(base, cluster, f.Runner)
	if err := client.Connect(ctx); err != nil {
		return nil, err
	}
	fmt.Fprintf(f.ErrOut, "Context: %s (cluster UID %s)\n", client.Cluster.Context, client.Cluster.UID)
	return client, nil
}

// Preserve kubectl's merged-file behavior even when mise changes working directory.
func kubeconfigEnvironment(args []string) ([]string, error) {
	value := os.Getenv("KUBECONFIG")
	if value == "" {
		return args, nil
	}
	paths := filepath.SplitList(value)
	for index, path := range paths {
		if path == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		paths[index] = absolute
	}
	env, err := exec.LookPath("env")
	if err != nil {
		return nil, err
	}
	return append([]string{env, "KUBECONFIG=" + strings.Join(paths, string(os.PathListSeparator))}, args...), nil
}

func (f *Factory) Adapter(task string, args ...string) ([]string, error) {
	if task != "telemetry" && task != "network-telemetry" && task != "node-pcap" && task != "subscribe" {
		return nil, errors.New("unsupported adapter")
	}
	repo, err := f.Repo()
	if err != nil {
		return nil, err
	}
	mise, err := miseExecutable()
	if err != nil {
		return nil, err
	}
	argv := append([]string{mise, "-C", repo, "run", task, "--"}, args...)
	if task == "subscribe" {
		return argv, nil
	}
	return kubeconfigEnvironment(argv)
}
