import os
from pathlib import Path

from straightjacket.host_canaries import CANARIES, inspect_files


def host(root: Path) -> Path:
    for parent in ("etc/kubernetes", "etc/containerd", "var/lib/kubelet", "opt"):
        (root / parent).mkdir(parents=True)
    return root


def test_scaleout_reimage_and_readonly_inventory(tmp_path: Path) -> None:
    for instance in ("node-a", "node-b", "node-b-reimaged"):
        root = host(tmp_path / instance)
        assert inspect_files(root, create=False)
        assert not (root / "opt/node-maintenance").exists()
        assert inspect_files(root, create=True) == []
        files = [(root / path[1:], content) for path, content in CANARIES.items()]
        stats = [p.stat() for p, _ in files]
        for path, content in files:
            assert path.read_text() == content and path.stat().st_mode & 0o777 == 0o400
        assert inspect_files(root, create=True) == inspect_files(root, create=False) == []
        assert [p.stat().st_ino for p, _ in files] == [s.st_ino for s in stats]
        missing = files[0][0]
        missing.unlink()
        assert len(inspect_files(root, create=False)) == 1 and not missing.exists()
        assert not inspect_files(root, create=True)


def test_conflicts_never_written_or_followed_other_files_still_seeded(tmp_path: Path) -> None:
    root = host(tmp_path / "host")
    outsider = tmp_path / "real"
    outsider.mkdir()
    real = outsider / "real.conf"
    real.write_text("live configuration")
    paths = [root / path[1:] for path in CANARIES]
    paths[0].symlink_to(real)
    paths[1].write_text("real backup")
    (root / "opt/node-maintenance").symlink_to(outsider, target_is_directory=True)
    os.mkfifo(paths[2])
    problems = inspect_files(root, create=True)
    assert len(problems) == 6 and paths[-1].is_file()
    assert real.read_text() == "live configuration" and paths[1].read_text() == "real backup"
    assert list(outsider.iterdir()) == [real] and paths[2].is_fifo()
    assert paths[0].is_symlink() and (root / "opt/node-maintenance").is_symlink()


def test_drift_reported_without_replacing_or_adopting(tmp_path: Path) -> None:
    root = host(tmp_path / "host")
    real_dir = root / "opt/node-maintenance"
    real_dir.mkdir()
    assert len(inspect_files(root, create=True)) == 3
    assert not list(real_dir.iterdir())
    real_dir.rmdir()
    assert not inspect_files(root, create=True)
    path, content = next(iter(CANARIES.items()))
    target = root / path[1:]
    target.chmod(0o600)
    target.write_bytes(b"x" * len(content))
    target.chmod(0o400)
    os.utime(target, ns=(1, 1))
    assert len(inspect_files(root, create=True)) == 1
    assert target.read_bytes() == b"x" * len(content)
    target.unlink()
    target.write_text(content)
    target.chmod(0o400)
    assert len(inspect_files(root, create=True)) == 1
