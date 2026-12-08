"""Program scope loading, host classification and the activity gate.

The scope file follows the LordMs program-intake schema (``scope.yaml``). The
tool only decides what is *machine-decidable*: whether a hostname matches an
explicit scope entry, and whether the scope record is complete enough to allow
active traffic at all. It never infers authorization from free text; anything
it cannot decide is treated restrictively.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .domain import normalize_hostname

MAX_SCOPE_BYTES = 1_000_000

IN_SCOPE = "IN_SCOPE"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
UNKNOWN = "THIRD_PARTY_OR_UNKNOWN"
# The host appears only inside a ``url`` entry. Probing is host-level and cannot
# enforce the entry's scheme, port or path, so such hosts are never probed.
URL_ONLY = "URL_SCOPE_ONLY"

PASSIVE = "PASSIVE"
ACTIVE_AUTHORIZED = "ACTIVE-AUTHORIZED"
LAB = "LAB"
BLOCKED = "BLOCKED"

PROCEED = "PROCEED"
PASSIVE_ONLY = "PASSIVE ONLY"
STOP = "STOP"

READY = "READY_FOR_SCOPE_GUARD"
WORKFLOW_PASSIVE_ONLY = "PASSIVE_ONLY"
NEEDS_REVIEW = "NEEDS_REVIEW"

# Only an affirmative, recognised value authorizes active work. Anything else
# (REVOKED, UNKNOWN, PASSIVE_ONLY, narrow manual grants, free text) blocks it.
AUTHORIZED_STATUSES = frozenset({"AUTHORIZED"})

LAB_PLATFORM_RE = re.compile(r"\b(local|lab|ctf)\b", re.IGNORECASE)

# A conservative safety net, not an interpretation of the policy. A hit blocks
# active work; the absence of a hit proves nothing.
AUTOMATION_DENIALS = (
    "no scanner", "no automated", "not allowed", "not permitted", "prohibited",
    "forbidden", "disallowed", "manual only", "manual-only", "only manual",
    "yasak", "izin yok", "izin verilmez", "otomasyon yok", "yalnız manuel", "yalnızca manuel",
)


class ScopeError(ValueError):
    """The scope file is missing, unreadable or structurally invalid."""


@dataclass(frozen=True, slots=True)
class ScopeEntry:
    type: str
    value: str
    notes: str = ""


@dataclass(slots=True)
class Scope:
    path: str
    sha256: str
    program_name: str
    platform: str
    authorization_status: str
    authorization_basis: str
    in_scope: list[ScopeEntry]
    out_of_scope: list[ScopeEntry]
    automation: str
    rate_limits: str
    third_party_policy: str
    workflow_status: str
    ambiguities: list[str]
    execution_profile: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    @property
    def is_lab(self) -> bool:
        return bool(LAB_PLATFORM_RE.search(self.platform))

    def wildcard_roots(self) -> list[str]:
        """Apex domains of well-formed ``*.example.com`` entries, for passive discovery."""
        roots = []
        for entry in self.in_scope:
            if entry.type == "wildcard" and entry.value.startswith("*."):
                try:
                    roots.append(normalize_hostname(entry.value[2:]))
                except ValueError:
                    continue
        return sorted(set(roots))

    def summary(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "program": self.program_name,
            "platform": self.platform,
            "authorization_status": self.authorization_status,
            "workflow_status": self.workflow_status,
            "automation": self.automation,
            "rate_limits": self.rate_limits,
            "third_party_policy": self.third_party_policy,
            "ambiguities": list(self.ambiguities),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class HostDecision:
    host: str
    status: str
    matched: str | None
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, "status": self.status, "matched": self.matched, "reason": self.reason}


@dataclass(slots=True)
class ActivityDecision:
    requested: str
    state: str
    decision: str
    reasons: list[str] = field(default_factory=list)
    restrictions: list[str] = field(default_factory=list)
    max_threads: int | None = None

    @property
    def allows_active(self) -> bool:
        return self.decision == PROCEED and self.state in {ACTIVE_AUTHORIZED, LAB}

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested": self.requested,
            "state": self.state,
            "decision": self.decision,
            "reasons": list(self.reasons),
            "restrictions": list(self.restrictions),
            "max_threads": self.max_threads,
        }

    def render(self, target: str) -> str:
        lines = [
            "Scope decision",
            f"State: {self.state}",
            f"Target: {target}",
            f"Decision: {self.decision}",
        ]
        lines += [f"Reason: {reason}" for reason in self.reasons]
        lines += [f"Restriction: {item}" for item in self.restrictions]
        return "\n".join(lines)


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value).strip()
    raise ScopeError(f"Expected a text value, got {type(value).__name__}")


def _section(data: dict[str, Any], name: str) -> dict[str, Any]:
    value = data.get(name) or {}
    if not isinstance(value, dict):
        raise ScopeError(f"'{name}' must be a mapping")
    return value


def _entries(raw: Any, label: str) -> list[ScopeEntry]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ScopeError(f"scope.{label} must be a list")
    entries = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ScopeError(f"scope.{label}[{index}] must be a mapping with type and value")
        entry_type = _text(item.get("type")).lower()
        value = _text(item.get("value"))
        if not entry_type or not value:
            raise ScopeError(f"scope.{label}[{index}] needs both 'type' and 'value'")
        entries.append(ScopeEntry(entry_type, value, _text(item.get("notes"))))
    return entries


def load_scope(path: str | Path) -> Scope:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - dependency declared in pyproject
        raise ScopeError("PyYAML is required to read scope.yaml") from exc

    file_path = Path(path).expanduser()
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise ScopeError(f"Cannot read scope file {file_path}: {exc.strerror or exc}") from exc
    if len(raw) > MAX_SCOPE_BYTES:
        raise ScopeError("Scope file is larger than 1 MB; refusing to parse it")
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ScopeError(f"Scope file is not valid UTF-8 YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ScopeError("Scope file must contain a mapping at the top level")

    program = _section(data, "program")
    authorization = _section(data, "authorization")
    scope_section = _section(data, "scope")
    testing = _section(data, "testing")
    third_party = _section(data, "third_party")
    workflow = _section(data, "workflow")
    ambiguities = data.get("ambiguities") or []
    if not isinstance(ambiguities, list):
        raise ScopeError("'ambiguities' must be a list")
    profile = data.get("execution_profile") or {}
    if not isinstance(profile, dict):
        raise ScopeError("'execution_profile' must be a mapping")

    scope = Scope(
        path=str(file_path.resolve()),
        sha256=hashlib.sha256(raw).hexdigest(),
        program_name=_text(program.get("name")),
        platform=_text(program.get("platform")),
        authorization_status=_text(authorization.get("status")),
        authorization_basis=_text(authorization.get("basis")),
        in_scope=_entries(scope_section.get("in_scope"), "in_scope"),
        out_of_scope=_entries(scope_section.get("out_of_scope"), "out_of_scope"),
        automation=_text(testing.get("automation")),
        rate_limits=_text(testing.get("rate_limits")),
        third_party_policy=_text(third_party.get("policy")),
        workflow_status=_text(workflow.get("status")).upper(),
        ambiguities=[_text(item) for item in ambiguities],
        execution_profile=profile,
    )
    for entry in scope.in_scope + scope.out_of_scope:
        problem = _pattern_problem(entry)
        if problem:
            scope.warnings.append(f"{entry.type} '{entry.value}' is ignored: {problem}")
    return scope


def _pattern_problem(entry: ScopeEntry) -> str | None:
    if entry.type == "wildcard":
        if not entry.value.startswith("*.") or "*" in entry.value[2:]:
            return "only the '*.example.com' form is understood"
        try:
            normalize_hostname(entry.value[2:])
        except ValueError:
            return "invalid wildcard base"
    elif entry.type == "domain":
        try:
            normalize_hostname(entry.value)
        except ValueError:
            return "not a hostname"
    elif entry.type == "url":
        if not (urlsplit(entry.value).hostname):
            return "URL has no hostname"
    elif entry.type in {"ip", "cidr"}:
        try:
            ipaddress.ip_network(entry.value, strict=False)
        except ValueError:
            return "not an IP address or network"
    return None


def _matches(entry: ScopeEntry, host: str, wildcard_any_depth: bool) -> tuple[bool, str]:
    """Return (matched, note). Unparseable entries never match."""
    if _pattern_problem(entry):
        return False, ""
    if entry.type == "domain":
        return host == normalize_hostname(entry.value), ""
    if entry.type == "url":
        url_host = urlsplit(entry.value).hostname or ""
        return host == normalize_hostname(url_host), ""
    if entry.type == "wildcard":
        base = normalize_hostname(entry.value[2:])
        if not host.endswith("." + base):
            return False, ""
        prefix = host[: -len(base) - 1]
        if "." in prefix and not wildcard_any_depth:
            return False, f"deeper than one label below {entry.value}; confirm program wildcard semantics"
        return True, ""
    if entry.type in {"ip", "cidr"}:
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(entry.value, strict=False), ""
        except ValueError:
            return False, ""
    return False, ""


def classify_host(scope: Scope | None, host: str, *, wildcard_any_depth: bool = False) -> HostDecision:
    """Classify one hostname or IP. Exclusions always win; no match means not authorized."""
    normalized = normalize_hostname(host)
    if scope is None:
        return HostDecision(normalized, UNKNOWN, None, "no scope file supplied")

    for entry in scope.out_of_scope:
        matched, _ = _matches(entry, normalized, wildcard_any_depth=True)
        if matched:
            return HostDecision(normalized, OUT_OF_SCOPE, f"{entry.type}:{entry.value}", "explicit out-of-scope entry")

    notes = []
    url_match = None
    for entry in scope.in_scope:
        matched, note = _matches(entry, normalized, wildcard_any_depth)
        if matched and entry.type == "url":
            url_match = url_match or entry
            continue
        if matched:
            return HostDecision(normalized, IN_SCOPE, f"{entry.type}:{entry.value}", "explicit in-scope entry")
        if note:
            notes.append(note)
    if url_match:
        return HostDecision(
            normalized,
            URL_ONLY,
            f"url:{url_match.value}",
            "only a URL entry names this host; host-level probing cannot enforce its scheme, port or path",
        )
    reason = notes[0] if notes else "no in-scope entry matches; third-party or unknown ownership"
    return HostDecision(normalized, UNKNOWN, None, reason)


def decide_activity(
    scope: Scope | None,
    *,
    active: bool,
    rate_limit: int | None,
) -> ActivityDecision:
    """Decide whether this run may send active traffic. Restrictive by construction."""
    if not active:
        decision = ActivityDecision("passive", PASSIVE, PROCEED, ["passive sources only; no traffic to targets"])
        if scope and scope.rate_limits:
            decision.restrictions.append(f"program rate limits: {scope.rate_limits}")
        return decision

    blocked = ActivityDecision("active", BLOCKED, STOP)
    if scope is None:
        blocked.reasons.append("active work requires --scope with a program scope.yaml")
        return blocked

    status = scope.workflow_status
    if status == WORKFLOW_PASSIVE_ONLY:
        return ActivityDecision("active", PASSIVE, PASSIVE_ONLY, ["workflow.status is PASSIVE_ONLY"])
    if status == NEEDS_REVIEW:
        blocked.reasons.append("workflow.status is NEEDS_REVIEW; resolve ambiguities first")
    elif status != READY:
        blocked.reasons.append(f"workflow.status must be {READY}, got {status or 'empty'}")
    if not scope.authorization_status:
        blocked.reasons.append("authorization.status is empty")
    elif scope.authorization_status.upper() not in AUTHORIZED_STATUSES:
        blocked.reasons.append(
            f"authorization.status must be one of {sorted(AUTHORIZED_STATUSES)}, got {scope.authorization_status}"
        )
    if not scope.automation:
        blocked.reasons.append("testing.automation is empty; automation policy unknown")
    else:
        lowered = scope.automation.lower()
        denial = next((phrase for phrase in AUTOMATION_DENIALS if phrase in lowered), None)
        if denial:
            blocked.reasons.append(f"testing.automation appears to restrict automation ('{denial}')")
    if not scope.in_scope:
        blocked.reasons.append("scope.in_scope is empty")
    if rate_limit is None:
        blocked.reasons.append("an explicit --rate-limit is required for active work")

    max_threads = None
    profile = scope.execution_profile
    interval = profile.get("minimum_interval_seconds")
    if interval is not None:
        try:
            if float(interval) > 1:
                blocked.reasons.append(
                    f"execution_profile.minimum_interval_seconds={interval} is stricter than httpx can enforce"
                )
            elif rate_limit is not None and rate_limit > int(1 / max(float(interval), 1e-9)):
                blocked.reasons.append("--rate-limit exceeds execution_profile.minimum_interval_seconds")
        except (TypeError, ValueError):
            blocked.reasons.append("execution_profile.minimum_interval_seconds is not a number")
    concurrency = profile.get("max_concurrency")
    if concurrency is not None:
        try:
            max_threads = max(1, int(concurrency))
        except (TypeError, ValueError):
            blocked.reasons.append("execution_profile.max_concurrency is not an integer")
    if profile.get("follow_redirects") is True:
        blocked.reasons.append("execution_profile asks to follow redirects; this tool never follows them")

    if blocked.reasons:
        return blocked

    state = LAB if scope.is_lab else ACTIVE_AUTHORIZED
    decision = ActivityDecision(
        "active",
        state,
        PROCEED,
        [f"workflow.status={status}", f"authorization.status={scope.authorization_status}"],
        max_threads=max_threads,
    )
    decision.restrictions += [
        f"only {IN_SCOPE} hosts are probed; exclusions win",
        "redirects are recorded, never followed",
        f"rate limit {rate_limit}/s" + (f"; program text: {scope.rate_limits}" if scope.rate_limits else ""),
    ]
    if scope.third_party_policy:
        decision.restrictions.append(f"third-party policy: {scope.third_party_policy}")
    if scope.ambiguities:
        decision.restrictions.append(f"{len(scope.ambiguities)} open ambiguities recorded in scope.yaml")
    return decision
