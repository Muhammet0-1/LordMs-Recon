"""Run folders, the run manifest and integrity sums."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .domain import contained_folder, slugify

MANIFEST = "run.json"
SUMS = "SHA256SUMS"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(slots=True)
class Run:
    folder: Path
    label: str
    started: datetime
    manifest: dict[str, Any] = field(default_factory=dict)

    def path(self, name: str) -> Path:
        target = (self.folder / name).resolve()
        if self.folder.resolve() not in target.parents:
            raise ValueError(f"Refusing to write outside the run folder: {name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def write_text(self, name: str, text: str) -> Path:
        target = self.path(name)
        target.write_text(text, encoding="utf-8")
        return target

    def write_json(self, name: str, payload: Any) -> Path:
        return self.write_text(name, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def create_run(output_root: Path, label: str, *, now: datetime | None = None, suffix: str = "") -> Run:
    started = now or utc_now()
    project = contained_folder(f"recon_{slugify(label)}", output_root)
    stamp = started.strftime("%Y%m%dT%H%M%SZ") + suffix
    folder = project / stamp
    attempt = 1
    while folder.exists():
        attempt += 1
        folder = project / f"{stamp}-{attempt}"
    folder.mkdir(parents=True)
    run = Run(folder=folder, label=label, started=started)
    run.manifest = {
        "schema": "lordms-recon/run-v2",
        "tool_version": __version__,
        "label": label,
        "started_at": iso(started),
        "finished_at": None,
        "outcome": "running",
    }
    return run


def finalize_run(run: Run, *, outcome: str) -> Path:
    run.manifest["finished_at"] = iso(utc_now())
    run.manifest["outcome"] = outcome
    run.write_json(MANIFEST, run.manifest)
    return write_sums(run.folder)


def write_sums(folder: Path) -> Path:
    lines = []
    for item in sorted(folder.rglob("*")):
        if item.is_file() and item.name != SUMS:
            digest = hashlib.sha256(item.read_bytes()).hexdigest()
            lines.append(f"{digest}  {item.relative_to(folder).as_posix()}")
    path = folder / SUMS
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def verify_sums(folder: Path) -> list[str]:
    """Return a list of problems; empty means every listed file matches."""
    problems = []
    sums = folder / SUMS
    if not sums.is_file():
        return [f"{SUMS} is missing"]
    for line in sums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        target = folder / name
        if not target.is_file():
            problems.append(f"missing: {name}")
        elif hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            problems.append(f"changed: {name}")
    return problems


def latest_runs(project_folder: Path, count: int = 2) -> list[Path]:
    runs = sorted(p for p in project_folder.iterdir() if p.is_dir() and (p / MANIFEST).is_file())
    return runs[-count:]
