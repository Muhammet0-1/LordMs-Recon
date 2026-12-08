"""Transparent research-value heuristics.

Scores rank where a human should look first. They are not severities and never
claim that a vulnerability exists.
"""

from __future__ import annotations

import statistics
from urllib.parse import urlsplit

from .models import DERIVED, OBSERVED, Signal, Target

HOST_KEYWORDS = {"dev", "test", "staging", "stage", "uat", "qa", "admin", "api", "beta", "internal", "preprod", "old"}
TITLE_KEYWORDS = {
    "swagger": ("api documentation title", 25),
    "openapi": ("api documentation title", 25),
    "graphql": ("graphql title", 20),
    "index of": ("directory listing title", 30),
    "phpmyadmin": ("database admin title", 25),
    "jenkins": ("ci server title", 20),
    "grafana": ("dashboard title", 15),
    "kibana": ("dashboard title", 15),
}


def research_value(score: int) -> str:
    if score >= 40:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def score_target(target: Target, in_scope_hosts: set[str] | None = None) -> Target:
    target.score = 0
    target.signals = []
    if not target.host:
        target.host = (urlsplit(target.url).hostname or "").lower()
    host = target.host
    title = target.title.lower()

    for label in host.split("."):
        if label in HOST_KEYWORDS:
            target.add(Signal("hostname-keyword", 15, OBSERVED, f"hostname label '{label}'"))
    if target.status_code in {401, 403}:
        target.add(Signal("restricted-response", 10, OBSERVED, f"HTTP {target.status_code}"))
    if target.status_code >= 500:
        target.add(Signal("server-error", 20, OBSERVED, f"HTTP {target.status_code}"))
    seen_titles = set()
    for keyword, (name, weight) in TITLE_KEYWORDS.items():
        if keyword in title and name not in seen_titles:
            seen_titles.add(name)
            target.add(Signal(name.replace(" ", "-"), weight, OBSERVED, f"title contains '{keyword}'"))
    if "admin" in host.split(".") and target.status_code == 403:
        target.add(Signal("admin-host-forbidden", 20, DERIVED, "admin hostname answered 403"))
    if target.cdn:
        target.add(Signal("third-party-edge", 0, OBSERVED,
                          f"served via {target.cdn}; provider infrastructure does not inherit scope"))
    if target.cnames:
        target.add(Signal("cname", 0, OBSERVED, "CNAME " + ", ".join(target.cnames[:3])))
    if target.location:
        location_host = (urlsplit(target.location).hostname or "").lower()
        if location_host and location_host != host:
            outside = in_scope_hosts is not None and location_host not in in_scope_hosts
            detail = f"redirects to {location_host}" + (" (not in scope; not followed)" if outside else " (not followed)")
            target.add(Signal("off-host-redirect", 5, OBSERVED, detail))

    target.research_value = research_value(target.score)
    return target


def apply_content_length_anomalies(targets: list[Target]) -> None:
    """Add a signal for values above mean + 2σ when enough samples exist."""
    if len(targets) < 6:
        return
    values = [target.content_length for target in targets]
    deviation = statistics.stdev(values)
    if not deviation:
        return
    threshold = statistics.mean(values) + (2 * deviation)
    for target in targets:
        if target.content_length > threshold:
            target.add(Signal("content-length-outlier", 20, DERIVED,
                              f"{target.content_length} bytes > mean + 2σ ({threshold:.0f})"))
            target.research_value = research_value(target.score)
