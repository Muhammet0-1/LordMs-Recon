"""Compare two runs to see what changed on the attack surface."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .reporting import REPORT_SCHEMA

TRACKED_FIELDS = ("status_code", "title", "webserver", "cdn", "location")


def load_report(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    if file_path.is_dir():
        file_path = file_path / "report.json"
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read report {file_path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != REPORT_SCHEMA:
        raise ValueError(f"{file_path} is not a {REPORT_SCHEMA} report")
    return data


def _size_bucket(length: int) -> int:
    """Coarse bucket so tiny dynamic changes do not show up as drift."""
    return 0 if length <= 0 else len(str(length))


def compare(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    before = {t["url"]: t for t in old.get("targets", [])}
    after = {t["url"]: t for t in new.get("targets", [])}
    changed = []
    for url in sorted(before.keys() & after.keys()):
        a, b = before[url], after[url]
        fields = {}
        for name in TRACKED_FIELDS:
            if a.get(name) != b.get(name):
                fields[name] = {"old": a.get(name), "new": b.get(name)}
        if sorted(a.get("technologies", [])) != sorted(b.get("technologies", [])):
            fields["technologies"] = {"old": sorted(a.get("technologies", [])), "new": sorted(b.get("technologies", []))}
        if _size_bucket(a.get("content_length", 0)) != _size_bucket(b.get("content_length", 0)):
            fields["content_length"] = {"old": a.get("content_length"), "new": b.get("content_length")}
        if fields:
            changed.append({"url": url, "changes": fields})

    old_hosts = {h["host"]: h["status"] for h in old.get("hosts", [])}
    new_hosts = {h["host"]: h["status"] for h in new.get("hosts", [])}
    return {
        "old": old.get("label"),
        "new": new.get("label"),
        "added_targets": sorted(after.keys() - before.keys()),
        "removed_targets": sorted(before.keys() - after.keys()),
        "changed_targets": changed,
        "new_hosts": sorted(new_hosts.keys() - old_hosts.keys()),
        "removed_hosts": sorted(old_hosts.keys() - new_hosts.keys()),
        "scope_changes": [
            {"host": h, "old": old_hosts[h], "new": new_hosts[h]}
            for h in sorted(old_hosts.keys() & new_hosts.keys())
            if old_hosts[h] != new_hosts[h]
        ],
    }


def render_markdown(result: dict[str, Any]) -> str:
    lines = ["# Recon diff", ""]
    sections = [
        ("New HTTP targets", result["added_targets"]),
        ("Gone HTTP targets", result["removed_targets"]),
        ("Newly discovered hosts", result["new_hosts"]),
        ("Disappeared hosts", result.get("removed_hosts", [])),
    ]
    for title, items in sections:
        lines += [f"## {title} ({len(items)})", ""]
        lines += [f"- `{item}`" for item in items] or ["_None._"]
        lines.append("")
    lines += [f"## Changed targets ({len(result['changed_targets'])})", ""]
    if not result["changed_targets"]:
        lines.append("_None._")
    for item in result["changed_targets"]:
        lines.append(f"- `{item['url']}`")
        for name, change in item["changes"].items():
            lines.append(f"  - {name}: `{change['old']}` → `{change['new']}`")
    lines.append("")
    if result["scope_changes"]:
        lines += ["## Scope status changes", ""]
        lines += [f"- `{c['host']}`: {c['old']} → {c['new']}" for c in result["scope_changes"]]
        lines.append("")
    return "\n".join(lines)


def has_changes(result: dict[str, Any]) -> bool:
    return any(result.get(key) for key in (
        "added_targets", "removed_targets", "changed_targets", "new_hosts", "removed_hosts", "scope_changes",
    ))
