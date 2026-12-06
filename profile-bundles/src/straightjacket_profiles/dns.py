"""DNS-name composition; recursive wildcards are not HTTP regex."""

import ipaddress
import re

LABEL = re.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\Z")


def normalize_domain(value: str) -> str:
    value = value.strip().lower().removesuffix(".")
    host = value.removeprefix("*.")
    if not host or len(host) > 253 or (not all(LABEL.fullmatch(part) for part in host.split("."))):
        raise ValueError(
            "Use DNS names or *.example.com for recursive subdomains, without URLs, ports "
            "or regex. Use ASCII/Punycode for international names."
        )
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return value
    raise ValueError("IP addresses belong in IP filtering, not a DNS domain list.")


def normalize_domains(values: list[str]) -> list[str]:
    return list(dict.fromkeys(normalize_domain(value) for value in values))


def effective_domains(values: list[str]) -> tuple[list[str], list[dict[str, str]]]:
    patterns = sorted(
        normalize_domains(values),
        key=lambda value: (len(value.removeprefix("*.").split(".")), value),
    )
    wildcards: set[str] = set()
    effective, redundant = ([], [])
    for pattern in patterns:
        parts = pattern.removeprefix("*.").split(".")
        covering = next(
            (
                ".".join(parts[index:])
                for index in range(1, len(parts))
                if ".".join(parts[index:]) in wildcards
            ),
            None,
        )
        if covering is not None:
            redundant.append({"domain": pattern, "covered_by": "*." + covering})
        else:
            effective.append(pattern)
            if pattern.startswith("*."):
                wildcards.add(pattern[2:])
    return (effective, redundant)


def matches_domain(pattern: str, host: str) -> bool:
    return host.endswith("." + pattern[2:]) if pattern.startswith("*.") else host == pattern


def dns_rules(enabled: bool, domains: list[str]) -> list[dict[str, str]]:
    if not enabled:
        return [{"matchPattern": "*"}]
    if not domains:
        raise ValueError("Select a baseline list or add a domain before enabling DNS allowlisting.")
    return [
        {"matchPattern": "**." + domain[2:]} if domain.startswith("*.") else {"matchName": domain}
        for domain in domains
    ]
