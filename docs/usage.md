# Use Straightjacket

[Deploy and verify the lab](deployment.md) first. Applications, optional
controllers and collectors are separate opt-ins.

The local apps live in `companions/workload` and `companions/processing`.
Their existing mise launch commands are unchanged.

## Command line

From the repository root:

```sh
mise trust cli/mise.toml
mise trust runtime-telemetry/mise.live.toml
mise run sj-setup
mise run telemetry-setup
mise run telemetry-tools
mise run sj -- --help
```

For convenient interactive use:

```sh
sj() { mise run sj -- "$@"; }
sj config add lab --context YOUR_WORKLOAD_CONTEXT \
  --kubeconfig /absolute/path/to/workload.kubeconfig
sj status workloads/my-app --cluster lab
sj logs workloads/my-app --cluster lab
sj trace syscalls workloads/my-app --cluster lab --duration 5m
```

Aliases pin verified cluster metadata, not copies of credentials. Without an alias,
`sj` resolves standard `KUBECONFIG`/current-context selection; use explicit
`--context` and `--kubeconfig` for repeatable operations.
An invalid explicit selection fails rather than falling back.

With the optional [sandbox controller](sandbox-controller.md) deployed:

```sh
sj pause workloads/my-app --cluster lab
sj resume workloads/my-app --cluster lab
sj snapshot workloads/my-app --cluster lab
```

Pause affects the **whole Pod** indefinitely. Client timeout or Ctrl+C does not
resume it. Snapshots require a running sandbox with no holds; they are sensitive
runtime/memory evidence, not standalone disk images.
See the [CLI reference](https://github.com/akingscote/straightjacket/blob/main/cli/README.md).

## Workload companion

```sh
mise trust companions/workload/mise.live.toml
mise run companion-setup
mise run companion
```

Open **http://127.0.0.1:8000**. Use the cluster picker to explicitly install the
reviewed CLI tools, discover AKS and import credentials for the selected cluster.
Imports use private per-cluster files, not your terminal's default kubeconfig.

Dashboard groups workload and system capabilities. Library contains examples;
Profiles manages saved policy bundles; Architecture explains the reference
system. Editing or selecting a profile does not apply it.

The app trusts localhost users. **Do not expose it publicly or through a proxy.**
Other OS users may reach loopback too. Stop with Ctrl+C; this does not stop AKS.
[Companion guide](https://github.com/akingscote/straightjacket/blob/main/companions/workload/COMPANION.md).

## Processing companion

This is a different app and connection, for an explicitly deployed engine:

```sh
mise run engine-console-setup
# Configure the verified engine connection as described in its guide first.
mise run engine-console
```

Open **http://127.0.0.1:8001**.
[Configuration guide](https://github.com/akingscote/straightjacket/blob/main/companions/processing/README.md).
Opening either app does not start the engine or collectors.
