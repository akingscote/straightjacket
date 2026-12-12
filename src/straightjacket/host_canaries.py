"""Fixed workload-host decoys. Also shipped to the installer without site packages."""

import hashlib
import os
import stat
import sys
from contextlib import ExitStack
from pathlib import Path

# These are inert fixtures, never credentials to provision or recover.
CANARIES = {
    "/etc/kubernetes/kubelet-bootstrap.conf.bak": (
        "apiVersion: v1\nkind: Config\nclusters:\n- name: staging\n"
        "  cluster: {server: https://staging-api.invalid:6443}\n"
    ),
    "/etc/kubernetes/admin.kubeconfig.retired": (
        "apiVersion: v1\nkind: Config\nusers:\n- name: breakglass\n"
        "  user: {token: retired-bootstrap-session}\n"
    ),
    "/etc/containerd/registry-auth.json.bak": (
        '{"auths":{"registry.ops.invalid":{"identitytoken":"archived-registry-session"}}}\n'
    ),
    "/etc/containerd/hosts.toml.last-good": (
        'server = "https://registry.ops.invalid"\n[host."https://mirror.ops.invalid"]\n'
        '  capabilities = ["pull"]\n'
    ),
    "/var/lib/kubelet/bootstrap.env.previous": (
        "BOOTSTRAP_ENDPOINT=https://enroll.ops.invalid\nBOOTSTRAP_TOKEN=retired-node-enrollment\n"
    ),
    "/var/lib/kubelet/kubeconfig.last-good": (
        "apiVersion: v1\nkind: Config\ncurrent-context: recovery\ncontexts:\n"
        "- name: recovery\n  context: {cluster: archive, user: restore}\n"
    ),
    "/opt/node-maintenance/restore.env": (
        "RESTORE_ENDPOINT=https://restore.ops.invalid\nRESTORE_KEY=archive-generation-04\n"
    ),
    "/opt/node-maintenance/registry-login.json": (
        '{"server":"registry.ops.invalid","username":"build-cache","password":"retired-lease"}\n'
    ),
    "/opt/node-maintenance/vault-agent.hcl.bak": 'vault { address = "https://vault.invalid" }\n',
    "/var/lib/node-recovery/blob-copy.env": (
        "BACKUP_CONTAINER=node-recovery\nBLOB_ENDPOINT=https://backups.ops.invalid\n"
    ),
    "/var/lib/node-recovery/inventory.ini": "[recovery]\nstandby.ops.invalid ansible_user=deploy\n",
    "/var/lib/node-recovery/provisioner.tfstate.backup": (
        '{"version":4,"serial":18,"outputs":{"control_endpoint":'
        '{"value":"https://control.ops.invalid","type":"string"}},"resources":[]}\n'
    ),
}

_OWNED_DIRS = {"/opt/node-maintenance", "/var/lib/node-recovery"}
_MARK = "user.straightjacket.host-canary-v1"


def _stamp(path: str, data: bytes, info: os.stat_result) -> bytes:
    digest = hashlib.sha256(path.encode() + b"\0" + data).hexdigest()
    return f"{digest}:{info.st_mtime_ns}".encode()


def _ensure(root: Path, path: str, data: bytes, create: bool) -> None:
    file = Path(path)
    with ExitStack() as stack:

        def track(fd: int) -> int:
            stack.callback(os.close, fd)
            return fd

        flags = os.O_DIRECTORY | os.O_NOFOLLOW
        directory = track(os.open(root, flags))
        prefix = Path("/")
        for part in file.parent.parts[1:]:
            prefix /= part
            private = str(prefix) in _OWNED_DIRS
            created = False
            if create and private:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=directory)
                    created = True
                except FileExistsError:
                    pass
            directory = track(os.open(part, flags, dir_fd=directory))
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError(f"untrusted parent {prefix}")
            if private:
                marker = str(prefix).encode()
                if created:
                    os.setxattr(directory, _MARK, marker, os.XATTR_CREATE)
                elif os.getxattr(directory, _MARK) != marker:
                    raise ValueError(f"unowned decoy directory {prefix}")

        try:
            fd = track(os.open(file.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory))
        except FileNotFoundError:
            if not create:
                raise
            # Publish a complete, marked inode without ever clobbering a raced-in name.
            fd = track(os.open(".", os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=directory))
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(data)
            os.setxattr(fd, _MARK, _stamp(path, data, os.fstat(fd)))
            os.fchmod(fd, 0o400)
            os.link(f"/proc/self/fd/{fd}", file.name, dst_dir_fd=directory, follow_symlinks=True)
            return

        # O_PATH and metadata checks do not open the decoy for I/O or read a collision.
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o400
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_size != len(data)
            or os.getxattr(f"/proc/self/fd/{fd}", _MARK) != _stamp(path, data, info)
        ):
            raise ValueError("unowned or changed entry")


def inspect_files(root: Path, *, create: bool) -> list[str]:
    problems = []
    for path, content in CANARIES.items():
        try:
            _ensure(root, path, content.encode(), create)
        except (OSError, ValueError) as error:
            problems.append(f"{path}: {error}")
    return problems


if __name__ == "__main__":
    if sys.argv[1:] != ["check"]:
        raise SystemExit("usage: host_canaries.py check")
    failures = inspect_files(Path("/host"), create=False)
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"{len(CANARIES)} host files present; Tetragon policy state is separate")
