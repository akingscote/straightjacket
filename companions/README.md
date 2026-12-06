# Companion apps

Two independent localhost interfaces, grouped here for discoverability.

| App | Directory | Default address | Start from the repository root |
| --- | --- | --- | --- |
| Workload lab | [workload](workload/README.md) | http://127.0.0.1:8000 | `mise run companion` |
| Processing engine | [processing](processing/README.md) | http://127.0.0.1:8001 | `mise run engine-console` |

First run: `mise run companion-setup` or `mise run engine-console-setup`.
The processing app also needs an explicit verified engine connection.
Existing task names are unchanged.

Each app owns its environment, lockfile, tests and private local data. They do
not share a database, credentials or selection state. Core telemetry/control APIs
and engine services remain outside this directory; the apps are consumers.

Do not expose either trusted-localhost interface publicly. Starting an app does
not deploy Azure resources or implicitly start independent collectors.
