"""Hostname validation and output-path safety."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path


DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SLUG_RE = re.compile(r"[^a-z0-9._-]+")


def _to_ascii(value: str) -> str:
    try:
        return value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized domain name.") from exc


def validate_domain(domain: str) -> str:
    """Validate a registrable-style hostname (two or more labels) and return it in ASCII form."""
    if not isinstance(domain, str) or not domain or domain != domain.strip():
        raise ValueError("Domain cannot be empty or contain surrounding whitespace.")
    if domain.endswith("."):
        raise ValueError("Domain cannot end with a dot.")

    normalized = _to_ascii(domain)
    if len(normalized) > 253:
        raise ValueError("Domain cannot exceed 253 characters.")

    labels = normalized.split(".")
    if len(labels) < 2 or any(not DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError("Provide a hostname such as example.com, not a URL, path, port, or wildcard.")
    return normalized


@dataclass(frozen=True, slots=True)
class HostSpec:
    """A probe input: a hostname or IP literal with an optional port."""

    host: str
    port: int | None = None

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True

    def probe_input(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}" if self.port else host


def normalize_hostname(value: str) -> str:
    """Normalize a hostname (single-label names allowed) or an IP literal."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Host cannot be empty or contain surrounding whitespace.")
    candidate = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    if candidate.endswith("."):
        raise ValueError("Host cannot end with a dot.")
    normalized = _to_ascii(candidate)
    if len(normalized) > 253:
        raise ValueError("Host cannot exceed 253 characters.")
    if any(not DOMAIN_LABEL_RE.fullmatch(label) for label in normalized.split(".")):
        raise ValueError(f"Not a hostname or IP address: {value!r}")
    return normalized


def parse_host_spec(value: str) -> HostSpec:
    """Parse ``host``, ``host:port``, ``1.2.3.4:port`` or ``[v6]:port``; URLs and paths are rejected."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Host cannot be empty.")
    value = value.strip()
    if "/" in value or "@" in value or "*" in value or "?" in value or "#" in value:
        raise ValueError(f"Expected host[:port], not a URL, path or wildcard: {value!r}")

    host, port_text = value, None
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            raise ValueError(f"Unclosed IPv6 bracket: {value!r}")
        host, rest = value[: end + 1], value[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"Unexpected text after IPv6 address: {value!r}")
            port_text = rest[1:]
    elif value.count(":") == 1:
        host, port_text = value.split(":")
    port = None
    if port_text is not None:
        if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            raise ValueError(f"Invalid port in {value!r}")
        port = int(port_text)
    return HostSpec(normalize_hostname(host), port)


def slugify(value: str) -> str:
    slug = SLUG_RE.sub("-", value.lower()).strip("-.")
    return slug[:80] or "target"


def build_output_folder(domain: str, base_dir: str | Path | None = None) -> tuple[Path, str]:
    """Return a safe output folder contained directly below ``base_dir``."""
    normalized = validate_domain(domain)
    return contained_folder(f"recon_{normalized}", base_dir), normalized


def contained_folder(name: str, base_dir: str | Path | None = None) -> Path:
    """Return ``base_dir/name`` and refuse anything that escapes ``base_dir``."""
    root = Path(base_dir or Path.cwd()).expanduser().resolve()
    folder = (root / name).resolve()
    if folder.parent != root:
        raise ValueError("Output folder must remain directly below the selected root.")
    return folder
