"""Typed records used throughout the pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse

OBSERVED = "OBSERVED"  # present in a tool artifact as-is
DERIVED = "DERIVED"  # deterministic inference from observed values

RESEARCH_VALUES = ("HIGH", "MEDIUM", "LOW")


@dataclass(slots=True)
class Signal:
    """One explainable reason to look at a target. Never a finding."""

    name: str
    weight: int
    evidence: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [str(item) for item in value if item not in (None, "")]
    return []


@dataclass(slots=True)
class Target:
    url: str
    host: str = ""
    status_code: int = 0
    title: str = ""
    content_length: int = 0
    webserver: str = ""
    technologies: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    cdn: str = ""
    location: str = ""
    score: int = 0
    research_value: str = "LOW"
    signals: list[Signal] = field(default_factory=list)

    @classmethod
    def from_httpx(cls, data: dict[str, Any]) -> "Target":
        url = data.get("url") or data.get("input")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("httpx record does not contain a valid URL")
        url = url.strip()
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("httpx record URL must use HTTP(S) and contain a hostname")

        cdn = ""
        if data.get("cdn"):
            cdn = str(data.get("cdn_name") or data.get("cdn_type") or "cdn")

        return cls(
            url=url,
            host=parsed.hostname.lower(),
            status_code=_int(data.get("status_code")),
            title=str(data.get("title") or "")[:300],
            content_length=_int(data.get("content_length")),
            webserver=str(data.get("webserver") or data.get("web_server") or "")[:200],
            technologies=_str_list(data.get("tech") or data.get("technologies")),
            ips=_str_list(data.get("a") or data.get("host_ip") or data.get("ip")),
            cnames=_str_list(data.get("cname")),
            cdn=cdn,
            location=str(data.get("location") or "")[:2000],
        )

    def add(self, signal: Signal) -> None:
        self.signals.append(signal)
        self.score += signal.weight

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["signals"] = [signal.to_dict() for signal in self.signals]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Target":
        signals = [Signal(**item) for item in data.get("signals", []) if isinstance(item, dict)]
        known = {name for name in cls.__dataclass_fields__ if name != "signals"}
        values = {key: value for key, value in data.items() if key in known}
        return cls(**values, signals=signals)
