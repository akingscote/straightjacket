"""Fixed, bounded milestone traffic. No arbitrary external targets or redirect following."""

import argparse
import json
import random
import socket
import ssl
import time
import uuid
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, build_opener

ORIGIN = "akingscote.co.uk"
PATHS = ("/", "/robots.txt", "/favicon.ico", "/milestone-not-found")
KINDS = ("https", "http", "peer-allowed", "peer-denied-probe")


def private_peer(value: str) -> str:
    address = IPv4Address(value)
    if not any(
        address in IPv4Network(network)
        for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("The test peer must be an explicitly selected RFC1918 IPv4 address.")
    return str(address)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def request(kind: str, peer: str, request_id: str, rng: random.Random) -> dict[str, object]:
    result: dict[str, object] = {"kind": kind, "request_id": request_id}
    started = time.monotonic()
    try:
        if kind in ("https", "http"):
            url = f"{kind}://{ORIGIN}{rng.choice(PATHS)}?sj_milestone={request_id}"
            result["url"] = url
            opener = build_opener(NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
            try:
                with opener.open(url, timeout=4) as response:
                    result["status"] = response.status
                    result["bytes_read"] = len(response.read(65_536))
            except HTTPError as error:
                result["status"] = error.code
                error.close()
            result["outcome"] = "http-response"
        elif kind in ("peer-allowed", "peer-denied-probe"):
            port = 8080
            if kind == "peer-denied-probe":
                while port == 8080:
                    port = rng.randint(1024, 65535)
            result.update(peer=private_peer(peer), port=port)
            with socket.create_connection((peer, port), timeout=2):
                result["outcome"] = "connected"
        else:
            raise ValueError("Unknown fixed traffic kind.")
    except (TimeoutError, URLError, OSError) as error:
        result["outcome"] = "request-error"
        result["error"] = str(error)[:512]
    result["duration_ms"] = round((time.monotonic() - started) * 1000)
    result["time"] = datetime.now(UTC).isoformat()
    return result


class Peer(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b'{"milestone":"owned-peer"}\n'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("peer", "client"))
    parser.add_argument("--peer-ip")
    parser.add_argument("--duration", type=int, default=900)
    parser.add_argument("--run-id", required=True, type=uuid.UUID)
    args = parser.parse_args()
    if not 1 <= args.duration <= 900:
        parser.error("duration must be 1..900 seconds")
    if args.mode == "peer":
        HTTPServer(("0.0.0.0", 8080), Peer).serve_forever()
        return
    peer = private_peer(args.peer_ip)
    print(
        json.dumps({"kind": "ready", "run_id": str(args.run_id), "waiting": "/tmp/start"}),
        flush=True,
    )
    waiting = time.monotonic() + 600
    while not Path("/tmp/start").exists():
        if time.monotonic() >= waiting:
            raise TimeoutError("Collectors were not explicitly started within ten minutes.")
        time.sleep(0.5)
    deadline = time.monotonic() + args.duration
    rng = random.SystemRandom()
    count = 0
    while time.monotonic() < deadline:
        kinds = list(KINDS)
        rng.shuffle(kinds)
        for kind in kinds:
            if time.monotonic() >= deadline:
                break
            count += 1
            result = request(kind, peer, f"{args.run_id}-{count}", rng)
            print(json.dumps(result | {"run_id": str(args.run_id)}), flush=True)
            time.sleep(min(rng.uniform(2, 4), max(0, deadline - time.monotonic())))
    print(
        json.dumps({"kind": "finished", "run_id": str(args.run_id), "requests": count}), flush=True
    )
    # Keep the exact Pod instance available for verification; activeDeadlineSeconds cleans it up.
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
