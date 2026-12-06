# Inspecting gVisor snapshots in WSL

Use an ordinary **Linux amd64 WSL shell**, not root. These commands inspect a
downloaded checkpoint; they do not restore or execute the captured workload.
Keep sensitive artifacts on the WSL Linux filesystem in a private directory,
not a shared `/mnt/c` recording/upload folder.

The [CLI reference](https://github.com/akingscote/straightjacket/blob/main/cli/README.md#snapshots-and-downloads)
covers opt-in container SAS issuance and `sj download snapshot` retrieval.
`mise.snapshot.toml` provides pinned `runsc` inspection tools.
That optional mise environment is Linux/amd64-only and includes the complete
runtime distribution. SAS authorization is container-wide; prefix selection only
chooses which snapshot is downloaded. The companion's per-file SAS links remain available.

The pinned `release-20261109.0` includes `runsc statefile`. Its supported flags
include `--list`, `--get`, `--output` and `--html`. This was checked against
the [pinned command implementation](https://github.com/google/gvisor/blob/release-20261109.0/runsc/cmd/sentry/forwardcmd/statefile.go).
It provides metadata and serialized-state inspection, not a mounted filesystem
or a generic ELF core dump.

## 1. Download and verify the completed snapshot

Use the authenticated Blob retrieval in
[sandbox-controller.md](sandbox-controller.md).
You need these four files together:

```text
manifest.json
checkpoint.img
pages.img
pages_meta.img
```

In WSL, set the exact downloaded directory and verify every expected file:

```bash
umask 077
read -r -p 'Absolute private snapshot directory: ' SNAPSHOT
cd "$SNAPSHOT"
python3 - <<'PY'
import hashlib
import json
from pathlib import Path
m = json.loads(Path("manifest.json").read_text())
files = m["artifact"]["files"]
assert len(files) == 3 and {f["name"] for f in files} == {
    "checkpoint.img", "pages.img", "pages_meta.img"
}
for item in files:
    path = Path(item["name"])
    assert path.is_file() and not path.is_symlink()
    assert path.stat().st_size == item["bytes"]
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    assert digest == item["sha256"], f"Checksum mismatch: {path.name}"
    print("VERIFIED", path.name, item["bytes"], digest)
print("Runtime:", m["runtime"]["release"])
print("Pod UID:", m["pod"]["uid"])
PY
```

Python 3.11+ is needed for `hashlib.file_digest`; the repository's mise Python
is suitable. Stop on any mismatch. Compare the manifest against the completed
operation receipt and the selected cluster/storage identity, not only against
files supplied by an unknown third party.

## 2. Obtain the matching complete runtime distribution

Use the snapshot's release, **not an arbitrary latest runsc**. The runtime
distribution includes the required `gvisor-bin/gvisor_sentry` sidecar; copying
only `runsc` can fail.

For the repository's currently pinned release, the reviewed full-archive
SHA-512 is in `src/straightjacket/config.py` / the deployed stack's
`sandbox.sha512`. Use the deployment's recorded digest if it differs.
Do not use a checksum fetched from the same unverified download as your only
trust decision.

```bash
RELEASE="$(python3 -c 'import json,re; r=json.load(open("manifest.json"))["runtime"]["release"]; m=re.fullmatch(r"(?:runsc version release-)?([0-9]{8}\.[0-9]+)",r); print(m[1]) if m else exit("Unrecognized runtime release")')"
read -r -p 'Reviewed full archive SHA-512 from that deployment: ' EXPECTED_SHA512
prepare_runsc() {
  unset RUNSC
python3 - "$RELEASE" "$EXPECTED_SHA512" <<'PY'
import re
import sys
assert re.fullmatch(r"[0-9]{8}\.[0-9]+", sys.argv[1]), "Unexpected runtime release"
assert re.fullmatch(r"[0-9a-f]{128}", sys.argv[2]), "Expected a full SHA-512"
PY
  test "$?" -eq 0 || return 1
  TOOLS="$(mktemp -d "$HOME/sj-inspect-$RELEASE-XXXXXX")" || return 1
  curl --fail --location --proto '=https' --proto-redir '=https' \
    "https://storage.googleapis.com/gvisor/releases/release/$RELEASE/x86_64/gvisor.tar.bz2" \
    --output "$TOOLS/gvisor.tar.bz2" || return 1
  printf '%s  %s\n' "$EXPECTED_SHA512" "$TOOLS/gvisor.tar.bz2" |
    sha512sum --check || return 1
  tar --extract --bzip2 --file "$TOOLS/gvisor.tar.bz2" \
    --directory "$TOOLS" --no-same-owner || return 1
  RUNSC="$TOOLS/runsc"
  "$RUNSC" --version
}
prepare_runsc
```

Confirm the printed release matches the manifest. The documented archive layout
is the same complete distribution installed by the lab. If a different release
changes its layout or flags, stop and inspect its verified distribution/help
rather than guessing.

## 3. Inspect without restoring

```bash
"${RUNSC:?Prepare and verify the matching runtime first}" statefile --list "$SNAPSHOT/checkpoint.img"
"$RUNSC" statefile --get cpu_features "$SNAPSHOT/checkpoint.img"
"$RUNSC" statefile --output "$SNAPSHOT/checkpoint.txt" "$SNAPSHOT/checkpoint.img"
"$RUNSC" statefile --html --output "$SNAPSHOT/checkpoint.html" "$SNAPSHOT/checkpoint.img"
```

Use new output filenames. `checkpoint.txt` is a structured object-graph dump.
It can expose process/task, memory-manager and filesystem-reference structures,
but field names/layout vary by runtime version. It is not a stable `ps` report.
The HTML version is a local inspection document, not a workload execution tool.
Open it only locally after reviewing its sensitivity.

For a recording, create a synthetic marker inside a running process before
snapshotting, then look only for that known value:

```bash
grep -n -F 'sj-demo-memory-marker' "$SNAPSHOT/checkpoint.txt"
strings -a -t x "$SNAPSHOT/pages.img" | grep -F 'sj-demo-memory-marker'
```

`strings` is triage, not a memory decoder. Absence does not prove the process
never held the value; compression, object layout, page reuse and capture timing
matter. A match does not, by itself, attribute those bytes to a PID or prove
that a filesystem file was exported. Do not dump every string on screen.

## What the three images mean

| Artifact | Interpretation |
| --- | --- |
| `checkpoint.img` | Serialized gVisor sandbox/kernel state; inspect with the matching `runsc statefile` |
| `pages.img` | Saved memory-page data in the runtime's checkpoint format |
| `pages_meta.img` | Runtime memory-page bookkeeping needed to interpret/restore those pages |

These are not automatically an ext4/VHD disk or an ELF process core. Do **not**
use `mount -o loop`, a generic disk browser, CRIU, Volatility or `gdb -c` as if
the formats were interchangeable. Do not run `runsc restore` on your WSL host
merely to inspect an untrusted checkpoint.

Image layers, external mounts and `emptyDir`/PVC contents are not an independent
disk export just because they were visible to the Pod. A Codex workspace on
`/tmp` can therefore need a **separate filesystem acquisition** for full file
content/provenance. A version-aware process/memory report and explicit mount
acquisition remain additional core forensic capabilities.
For a reproducible synthetic memory marker, seed the long-lived process's
environment as well as a file before snapshotting. Terminal display buffers
can use non-ASCII layouts, and an external file's bytes are not guaranteed to
appear in saved pages. Report absent marker matches as inconclusive.

Pause/resume/snapshot can all be demonstrated on one Codex Pod. Snapshot requires
known-running state without holds; explicitly resume your own manual hold first.
It briefly checkpoints/restores in place, so active API connections or terminal
sessions can be affected. Save the exact Pod UID and operation receipt.
