"""Constrained wrappers around ProjectDiscovery tools.

Every command line is built here, from fixed safe flags plus validated values,
so the policy is reviewable in one place. Commands are returned for the run
manifest; raw tool output is kept as-is for evidence.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence
from urllib.parse import urlsplit

from .domain import validate_domain

HTTPX_CANDIDATES = ("httpx-pd", "httpx", "httpx-toolkit")
MAX_TEMPLATE_BYTES = 256_000
FORBIDDEN_TEMPLATE_KEYS = {"headless", "code", "javascript", "file", "workflows", "flow"}
FORBIDDEN_TEMPLATE_MARKERS = ("interactsh", "{{oast", "fuzzing:", "self-contained")


class ToolError(RuntimeError):
    """An external tool is missing, misidentified or failed."""


@dataclass(slots=True)
class CommandRecord:
    tool: str
    argv: list[str]
    returncode: int
    stdin_lines: int = 0

    def to_dict(self) -> dict:
        return {"tool": self.tool, "argv": self.argv, "returncode": self.returncode, "stdin_lines": self.stdin_lines}


@dataclass(slots=True)
class CommandLog:
    records: list[CommandRecord] = field(default_factory=list)


def resolve_binary(explicit: str | None, candidates: Sequence[str]) -> str:
    names = [explicit] if explicit else list(candidates)
    for name in names:
        if name:
            found = shutil.which(name)
            if found:
                return found
    expected = explicit or " or ".join(candidates)
    raise ToolError(f"Required executable not found in PATH: {expected}")


def run_command(
    args: Sequence[str],
    *,
    input_text: str | None = None,
    timeout: int = 300,
    log: CommandLog | None = None,
    tool: str = "",
) -> str:
    argv = list(args)
    try:
        stdin_kwargs = {"input": input_text} if input_text is not None else {"stdin": subprocess.DEVNULL}
        result = subprocess.run(
            argv,
            **stdin_kwargs,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"Command timed out after {timeout}s: {Path(argv[0]).name}") from exc
    except OSError as exc:
        raise ToolError(f"Could not start {Path(argv[0]).name}: {exc}") from exc

    if log is not None:
        lines = len(input_text.splitlines()) if input_text else 0
        log.records.append(CommandRecord(tool or Path(argv[0]).name, argv, result.returncode, lines))
    if result.returncode != 0:
        detail = (result.stderr.strip() or result.stdout.strip() or "no diagnostic output")[-2000:]
        raise ToolError(f"{Path(argv[0]).name} exited with status {result.returncode}: {detail}")
    return result.stdout


def verify_projectdiscovery(executable: str, *, timeout: int = 30) -> None:
    """Refuse a same-named but different program (for example the Python ``httpx`` client)."""
    try:
        result = subprocess.run([executable, "-version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToolError(f"Could not identify {executable}: {exc}") from exc
    banner = (result.stdout + result.stderr).lower()
    if "projectdiscovery" not in banner and "current version" not in banner:
        raise ToolError(f"{executable} does not identify as a ProjectDiscovery tool; pass the right binary explicitly")


def tool_version(executable: str, *, timeout: int = 30) -> str:
    try:
        result = subprocess.run([executable, "-version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    for line in (result.stdout + result.stderr).splitlines():
        if "version" in line.lower():
            return line.split("Version:")[-1].strip()[:80] or "unknown"
    return "unknown"


# --------------------------------------------------------------------------- passive


def subfinder_command(executable: str, domain: str) -> list[str]:
    # Passive sources only: no -active, no -recursive brute force.
    return [executable, "-d", validate_domain(domain), "-silent", "-nc"]


def run_subfinder(domain: str, *, binary: str | None, timeout: int, log: CommandLog) -> str:
    executable = resolve_binary(binary, ("subfinder",))
    return run_command(subfinder_command(executable, domain), timeout=timeout, log=log, tool="subfinder")


# --------------------------------------------------------------------------- active


def httpx_command(executable: str, *, rate_limit: int, threads: int, timeout: int) -> list[str]:
    if rate_limit <= 0 or threads <= 0:
        raise ValueError("rate limit and threads must be positive")
    return [
        executable,
        "-silent", "-json", "-nc",
        "-sc", "-title", "-server", "-td", "-cl", "-location", "-ip", "-cname", "-cdn",
        "-rl", str(rate_limit),
        "-t", str(threads),
        "-retries", "0",
        "-timeout", str(timeout),
        # No -fr / -fhr: redirects are recorded via -location, never followed.
    ]


def run_httpx(
    probe_inputs: list[str],
    *,
    binary: str | None,
    rate_limit: int,
    threads: int,
    request_timeout: int,
    timeout: int,
    log: CommandLog,
) -> str:
    executable = resolve_binary(binary, HTTPX_CANDIDATES)
    verify_projectdiscovery(executable)
    command = httpx_command(executable, rate_limit=rate_limit, threads=threads, timeout=request_timeout)
    return run_command(command, input_text="\n".join(probe_inputs) + "\n", timeout=timeout, log=log, tool="httpx")


# --------------------------------------------------------------------------- triage


@dataclass(frozen=True, slots=True)
class ReviewedTemplate:
    path: str
    sha256: str
    template_id: str

    def to_dict(self) -> dict:
        return {"path": self.path, "sha256": self.sha256, "id": self.template_id}


def review_template(path: str | Path) -> ReviewedTemplate:
    """Accept one plain HTTP/DNS/SSL template file; refuse anything that widens impact."""
    import yaml

    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise ToolError(f"Template must be a single file, not a directory or missing path: {file_path}")
    if file_path.suffix.lower() not in {".yaml", ".yml"}:
        raise ToolError(f"Template must be a .yaml/.yml file: {file_path}")
    raw = file_path.read_bytes()
    if len(raw) > MAX_TEMPLATE_BYTES:
        raise ToolError(f"Template is unexpectedly large: {file_path}")
    text = raw.decode("utf-8", errors="replace")
    lowered = text.lower()
    marker = next((item for item in FORBIDDEN_TEMPLATE_MARKERS if item in lowered), None)
    if marker:
        raise ToolError(f"Template uses a disallowed feature ({marker}): {file_path}")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ToolError(f"Template is not valid YAML: {file_path}: {exc}") from exc
    if not isinstance(data, dict) or not data.get("id"):
        raise ToolError(f"Template has no id: {file_path}")
    forbidden = sorted(FORBIDDEN_TEMPLATE_KEYS.intersection(data))
    if forbidden:
        raise ToolError(f"Template uses disallowed protocol(s) {', '.join(forbidden)}: {file_path}")
    return ReviewedTemplate(str(file_path.resolve()), hashlib.sha256(raw).hexdigest(), str(data["id"]))


def nuclei_command(
    executable: str,
    *,
    targets_file: Path,
    templates: list[ReviewedTemplate],
    rate_limit: int,
    output_file: Path,
) -> list[str]:
    if not templates:
        raise ValueError("at least one reviewed template is required")
    command = [executable, "-l", str(targets_file)]
    for template in templates:
        command += ["-t", template.path]
    command += [
        "-c", "1", "-bs", "1",
        "-rl", str(rate_limit),
        "-retries", "0",
        "-timeout", "10",
        "-ni",  # no interactsh / OAST
        "-dr",  # never follow redirects
        "-duc",  # no update checks during a run
        "-ept", "headless,code,javascript,file,workflow",
        "-jsonl", "-or", "-ot",
        "-silent", "-nc",
        "-o", str(output_file),
    ]
    return command


def run_nuclei(
    urls: list[str],
    templates: list[ReviewedTemplate],
    folder: Path,
    *,
    binary: str | None,
    rate_limit: int,
    timeout: int,
    log: CommandLog,
) -> Path:
    executable = resolve_binary(binary, ("nuclei",))
    verify_projectdiscovery(executable)
    targets_path = folder / "nuclei-targets.txt"
    output_path = folder / "nuclei.jsonl"
    targets_path.write_text("\n".join(urls) + "\n", encoding="utf-8")
    command = nuclei_command(
        executable, targets_file=targets_path, templates=templates, rate_limit=rate_limit, output_file=output_path
    )
    run_command(command, timeout=timeout, log=log, tool="nuclei")
    if not output_path.exists():
        output_path.write_text("", encoding="utf-8")
    return output_path


def parse_nuclei_candidates(path: Path, allowed_hosts: set[str]) -> tuple[list[dict], list[str]]:
    """Every match is at most a CANDIDATE; out-of-scope matches are dropped with a warning."""
    candidates, warnings = [], []
    for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError("not an object")
        except (json.JSONDecodeError, ValueError) as exc:
            warnings.append(f"Skipped nuclei line {number}: {exc}")
            continue
        matched = str(record.get("matched-at") or record.get("host") or "")
        host = (urlsplit(matched).hostname or matched.split(":")[0]).lower()
        if host not in allowed_hosts:
            warnings.append(f"Dropped nuclei match outside the probed scope: {host or '?'}")
            continue
        info = record.get("info") if isinstance(record.get("info"), dict) else {}
        candidates.append({
            "status": "CANDIDATE",
            "template_id": str(record.get("template-id") or ""),
            "name": str(info.get("name") or ""),
            "template_severity_label": str(info.get("severity") or ""),
            "matched_at": matched,
            "evidence": "OBSERVED",
            "note": "scanner signal only; needs independent reproduction before any severity claim",
        })
    return candidates, warnings
