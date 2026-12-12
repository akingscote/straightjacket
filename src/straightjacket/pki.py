"""CFSSL generation and Key Vault import; private material stays out of Pulumi inputs."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import certifi

from straightjacket.assets import ASSET_ROOT
from straightjacket.config import WorkloadConfig

VAULT_FILES = {
    "lab-root-ca": "ca.pem",
}


def signing_profile_digest() -> str:
    return hashlib.sha256((ASSET_ROOT / "pki/ca-config.json").read_bytes()).hexdigest()


def issuer_profile_digest() -> str:
    return hashlib.sha256(
        (ASSET_ROOT / "pki/inspection-issuer-config.json").read_bytes()
    ).hexdigest()


def issuer_expiry(directory: Path) -> str:
    value = run(["openssl", "x509", "-in", str(directory / "issuer.pem"), "-noout", "-enddate"])
    expiry = datetime.strptime(value.strip().removeprefix("notAfter="), "%b %d %H:%M:%S %Y %Z")
    return expiry.replace(tzinfo=UTC).isoformat()


def public_trust_bundle(directory: Path) -> str:
    """Combine the public lab root with Mozilla roots, never signing/proxy material."""
    path = directory / "ca.pem"
    certificate = path.read_text()
    if not re.fullmatch(
        r"\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*",
        certificate,
    ):
        raise ValueError(
            "ca.pem must contain exactly one public certificate and no other material."
        )
    constraints = run(["openssl", "x509", "-in", str(path), "-noout", "-ext", "basicConstraints"])
    if "CA:TRUE" not in constraints:
        raise ValueError("The workload trust anchor must be a CA certificate, not a proxy leaf.")
    run(["openssl", "verify", "-check_ss_sig", "-CAfile", str(path), str(path)])
    bundle = Path(certifi.where()).read_text().rstrip() + "\n" + certificate.strip() + "\n"
    if len(bundle.encode()) > 900_000:
        raise ValueError("The public workload trust bundle exceeds its ConfigMap size budget.")
    return bundle


def run(command: list[str], input_text: str | None = None) -> str:
    return subprocess.run(
        command, input=input_text, text=True, capture_output=True, check=True
    ).stdout


def write_private(path: Path, text: str) -> None:
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            os.chmod(temporary, 0o600)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def generate(directory: Path, domains: list[str], revision: int) -> None:
    WorkloadConfig(allowed_domains=domains)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    ca, key = directory / "ca.pem", directory / "ca-key.pem"
    if ca.exists() != key.exists():
        raise ValueError(
            "Incomplete CA state. Restore the missing file; do not silently replace the CA."
        )
    if not ca.exists():
        result = json.loads(
            run(
                ["cfssl", "gencert", "-initca", "-"],
                (ASSET_ROOT / "pki/ca-csr.json").read_text(),
            )
        )
        write_private(ca, result["cert"])
        write_private(key, result["key"])
    run(["openssl", "x509", "-in", str(ca), "-checkend", "2592000", "-noout"])
    metadata = directory / "issuance.json"
    desired = {
        "domains": domains,
        "revision": revision,
        "signing_profile_sha256": signing_profile_digest(),
    }
    current = json.loads(metadata.read_text()) if metadata.exists() else None
    leaf = directory / "proxy.pem"
    renew = current != desired or not leaf.exists() or not (directory / "proxy-key.pem").exists()
    if not renew:
        check = subprocess.run(
            ["openssl", "x509", "-in", str(leaf), "-checkend", "604800", "-noout"],
            capture_output=True,
        )
        if check.returncode not in (0, 1):
            check.check_returncode()
        renew = check.returncode == 1
    if renew:
        csr = {"CN": domains[0], "hosts": domains, "key": {"algo": "ecdsa", "size": 256}}
        result = json.loads(
            run(
                [
                    "cfssl",
                    "gencert",
                    f"-ca={ca}",
                    f"-ca-key={key}",
                    f"-config={ASSET_ROOT / 'pki/ca-config.json'}",
                    "-profile=proxy",
                    "-",
                ],
                json.dumps(csr),
            )
        )
        write_private(leaf, result["cert"])
        write_private(directory / "proxy-key.pem", result["key"])
        write_private(metadata, json.dumps(desired))
    run(["openssl", "verify", "-purpose", "sslserver", "-CAfile", str(ca), str(leaf)])
    for domain in domains:
        run(["openssl", "x509", "-in", str(leaf), "-checkhost", domain, "-noout"])
    public_key = run(["openssl", "pkey", "-in", str(directory / "proxy-key.pem"), "-pubout"])
    certificate_key = run(["openssl", "x509", "-in", str(leaf), "-pubkey", "-noout"])
    if public_key != certificate_key:
        raise ValueError("Proxy certificate/private key mismatch.")
    write_private(
        directory / "proxy-bundle.pem",
        leaf.read_text()
        + run(
            [
                "openssl",
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                str(directory / "proxy-key.pem"),
            ]
        ),
    )


def upload(directory: Path, vault: str, subscription: str, timeout: int = 600) -> None:
    operations = [
        [
            "az",
            "keyvault",
            "certificate",
            "import",
            "--name",
            "lab-proxy-tls",
            "--file",
            str(directory / "proxy-bundle.pem"),
        ],
        *[
            [
                "az",
                "keyvault",
                "secret",
                "set",
                "--name",
                name,
                "--file",
                str(directory / filename),
                "--encoding",
                "utf-8",
            ]
            for name, filename in VAULT_FILES.items()
        ],
    ]
    upload_operations(operations, vault, subscription, timeout)


def upload_operations(
    operations: list[list[str]], vault: str, subscription: str, timeout: int = 600
) -> None:
    for operation in operations:
        deadline = time.monotonic() + timeout
        while True:
            result = subprocess.run(
                [
                    *operation,
                    "--vault-name",
                    vault,
                    "--subscription",
                    subscription,
                    "--output",
                    "none",
                    "--only-show-errors",
                ],
                text=True,
                capture_output=True,
            )
            if result.returncode == 0:
                break
            if "ForbiddenByRbac" not in result.stderr or time.monotonic() >= deadline:
                raise subprocess.CalledProcessError(
                    result.returncode, result.args, stderr=result.stderr
                )
            time.sleep(10)


def generate_issuer(directory: Path, revision: int) -> None:
    ca, key = directory / "ca.pem", directory / "ca-key.pem"
    if not ca.is_file() or not key.is_file():
        raise ValueError("Restore/bootstrap the original root before issuing an intermediate.")
    run(["openssl", "x509", "-in", str(ca), "-checkend", "8035200", "-noout"])
    metadata = directory / "issuer-issuance.json"
    desired = {"revision": revision, "signing_profile_sha256": issuer_profile_digest()}
    issuer, issuer_key = directory / "issuer.pem", directory / "issuer-key.pem"
    if issuer.exists() != issuer_key.exists():
        raise ValueError("Incomplete inspection issuer state. Restore the missing file.")
    current = json.loads(metadata.read_text()) if metadata.exists() else None
    renew = current != desired or not issuer.exists()
    if not renew:
        check = subprocess.run(
            ["openssl", "x509", "-in", str(issuer), "-checkend", "604800", "-noout"],
            capture_output=True,
        )
        if check.returncode not in (0, 1):
            check.check_returncode()
        renew = check.returncode == 1
    if renew:
        result = json.loads(
            run(
                [
                    "cfssl",
                    "gencert",
                    f"-ca={ca}",
                    f"-ca-key={key}",
                    f"-config={ASSET_ROOT / 'pki/inspection-issuer-config.json'}",
                    "-profile=inspection-issuer",
                    "-",
                ],
                json.dumps(
                    {
                        "CN": "Straightjacket inspection issuer",
                        "key": {"algo": "ecdsa", "size": 256},
                    }
                ),
            )
        )
        write_private(issuer, result["cert"])
        write_private(issuer_key, result["key"])
        write_private(metadata, json.dumps(desired))
    run(["openssl", "verify", "-CAfile", str(ca), str(issuer)])
    constraints = run(["openssl", "x509", "-in", str(issuer), "-noout", "-ext", "basicConstraints"])
    if "CA:TRUE, pathlen:0" not in constraints:
        raise ValueError("Inspection issuer must be an intermediate with pathlen zero.")
    if run(["openssl", "pkey", "-in", str(issuer_key), "-pubout"]) != run(
        ["openssl", "x509", "-in", str(issuer), "-pubkey", "-noout"]
    ):
        raise ValueError("Inspection issuer certificate/private key mismatch.")
    write_private(
        directory / "issuer-bundle.pem",
        issuer.read_text()
        + ca.read_text()
        + run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(issuer_key)]),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["generate", "bootstrap", "bootstrap-issuer"])
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--domains", required=True, help="JSON array of exact DNS names")
    parser.add_argument("--revision", type=int, default=1)
    parser.add_argument("--vault-name")
    parser.add_argument("--subscription")
    args = parser.parse_args()
    domains: Any = json.loads(args.domains)
    if not isinstance(domains, list) or not all(isinstance(value, str) for value in domains):
        parser.error("--domains must be a JSON array of strings.")
    if args.revision < 1:
        parser.error("--revision must be positive.")
    if args.action in ("bootstrap", "bootstrap-issuer") and (
        not args.vault_name or not args.subscription
    ):
        parser.error("bootstrap requires --vault-name and --subscription.")
    try:
        if args.action == "bootstrap-issuer":
            generate_issuer(args.directory, args.revision)
            upload_operations(
                [
                    [
                        "az",
                        "keyvault",
                        "certificate",
                        "import",
                        "--name",
                        "inspection-issuer",
                        "--file",
                        str(args.directory / "issuer-bundle.pem"),
                    ]
                ],
                args.vault_name,
                args.subscription,
            )
        else:
            generate(args.directory, domains, args.revision)
            if args.action == "bootstrap":
                upload(args.directory, args.vault_name, args.subscription)
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"PKI command failed: {error.cmd[0]}\n{error.stderr or ''}")
    except (OSError, ValueError) as error:
        parser.exit(1, f"PKI error: {error}\n")
    print("PKI operation completed. Root signing key remains local; no key material was printed.")


if __name__ == "__main__":
    main()
