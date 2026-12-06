"""Fixed exec-to-private-socket bridge; collection does not belong to this process."""

import json
import socket
import sys
from typing import Any

from straightjacket_telemetry.wire import (
    MAX_REQUEST,
    MAX_RESPONSE,
    SOCKET_PATH,
    VERSION,
    TelemetryError,
    integer,
    request,
)


def rpc(value: dict[str, Any], path: str = SOCKET_PATH) -> dict[str, Any]:
    encoded = json.dumps(value, separators=(",", ":")).encode() + b"\n"
    if len(encoded) > MAX_REQUEST:
        raise TelemetryError("invalid", "Node request exceeds its byte limit.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(60)
        connection.connect(path)
        connection.sendall(encoded)
        with connection.makefile("rb") as reader:
            line = reader.readline(MAX_RESPONSE + 1)
    if not line.endswith(b"\n") or len(line) > MAX_RESPONSE:
        raise TelemetryError("protocol", "Invalid node response framing.")
    value = json.loads(line)
    if not isinstance(value, dict):
        raise TelemetryError("protocol", "Invalid node response.")
    return value


def main() -> None:
    try:
        value = json.loads(sys.argv[1])
        follow = isinstance(value, dict) and value.get("operation") == "follow"
        if follow:
            value = {**value, "operation": "read"}
        request(value)
        while True:
            response = rpc(value)
            print(json.dumps(response, separators=(",", ":"), ensure_ascii=False), flush=True)
            if not follow or not response.get("ok"):
                return
            result = response["result"]
            records = result["records"]
            after = integer(value["after"], 0, (1 << 63) - 1, "cursor")
            value["after"] = (
                records[-1]["sequence"] if records else max(after, result["through_sequence"])
            )
            if result["session"]["phase"] in ("failed", "stopped", "expired") and not records:
                return
    except BrokenPipeError:
        return
    except (ValueError, KeyError, OSError, TelemetryError) as error:
        print(
            json.dumps(
                {
                    "schema_version": VERSION,
                    "ok": False,
                    "error": {
                        "code": error.code if isinstance(error, TelemetryError) else "unavailable",
                        "message": str(error)[:2000],
                    },
                }
            ),
            flush=True,
        )


if __name__ == "__main__":
    main()
