"""Exact-domain validation shared by HTTP capture consumers and command recipes."""

import re
from typing import Any


def allowed_domains(value: Any) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError(
            "The selected profile needs a non-empty allowed_domains list in DNS settings."
        )
    for domain in value:
        if (
            not isinstance(domain, str)
            or len(domain) > 253
            or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain)
        ):
            raise ValueError(
                "DNS settings must use exact lowercase domains, not URLs or wildcards."
            )
    return value
