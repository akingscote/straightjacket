"""Subprocess fixture for the real agent's pipe, renewal and cleanup paths."""

import json
import os
import signal
import sys
import time
from pathlib import Path


def main() -> None:
    options = json.loads(sys.argv[1])
    root = Path(os.environ["TEST_TELEMETRY_DIRECTORY"])
    owner = root / options["lease"]
    mode, source = options["mode"], options["source"]
    sandbox = "b" * 64

    def emit(**value: object) -> None:
        print(json.dumps({"schema_version": 1, **value}), flush=True)

    if mode == "inspect":
        print(json.dumps({"sandbox": sandbox}), flush=True)
    elif mode == "start":
        ending = False

        def stop(_signal: int, _frame: object) -> None:
            nonlocal ending
            ending = True

        signal.signal(signal.SIGTERM, stop)
        owner.write_text(str(os.getpid()))
        profile = options["profile"]
        emit(
            kind="capture" if source == "activity" else "runtime",
            sandbox=sandbox,
            profile=profile,
            policy_revision=options.get("policy_revision"),
        )
        number = 0
        try:
            while not ending:
                control = owner.with_suffix(".profile")
                if control.exists():
                    profile = control.read_text()
                    control.unlink()
                    emit(kind="capture", sandbox=sandbox, profile=profile)
                number += 1
                emit(
                    kind="health",
                    received=number,
                    collector_dropped=0,
                    invalid=0,
                    oversized=0,
                    profile=profile if source == "activity" else None,
                )
                time.sleep(0.01)
        finally:
            owner.unlink()
    elif mode == "stop":
        if owner.exists():
            pid = int(owner.read_text())
            if options["lease"].encode() not in Path(f"/proc/{pid}/cmdline").read_bytes():
                raise RuntimeError("Reused fixture PID.")
            os.kill(pid, signal.SIGTERM)
            deadline = time.monotonic() + 2
            while owner.exists() and time.monotonic() < deadline:
                time.sleep(0.005)
            if owner.exists():
                raise RuntimeError("Fixture cleanup failed.")
        print('{"stopped":true}', flush=True)
    elif mode == "renew":
        if not owner.exists():
            raise RuntimeError("No owned collector.")
        print('{"renewed":true}', flush=True)
    elif mode == "update":
        owner.with_suffix(".profile").write_text(options["profile"])
        print(json.dumps({"requested_profile": options["profile"]}), flush=True)
    elif mode == "level":
        print(json.dumps({"requested_level": options["level"], "status": "applied"}), flush=True)
    else:
        raise ValueError("Unsupported fixture operation.")


if __name__ == "__main__":
    main()
