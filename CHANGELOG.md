# Changelog

All notable changes to this project will be documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.0.0] - 2026-12-08

Version 2 moves the authorization rules from the README into the code. Breaking changes are listed first.

### Changed (breaking)

- Subcommands: `scope`, `run`, `triage`, `diff`, `verify`, `serve`. The old `lordms-recon -d example.com` form prints a migration hint.
- Active HTTP probing requires `--scope` and an explicit `--rate-limit`; without them the run stops with exit code 3 before any traffic.
- Priority labels `CRITICAL/HIGH/MEDIUM/LOW` are replaced by research value `HIGH/MEDIUM/LOW`; signals carry `OBSERVED` or `DERIVED` evidence labels.
- Runs are written to `recon_<label>/<UTC timestamp>/` with `run.json` and `SHA256SUMS`.
- Python 3.11+ is required; PyYAML is now a dependency.
- Active work requires `authorization.status: AUTHORIZED`; any other value (`REVOKED`, `UNKNOWN`, `PASSIVE_ONLY`, narrow manual grants) blocks it.

### Added

- Scope reader for the LordMs program-intake `scope.yaml` schema (`domain`, `wildcard`, `url`, `ip`, `cidr`).
- Scope gate with states `PASSIVE`, `ACTIVE-AUTHORIZED`, `LAB`, `BLOCKED`: checks workflow status, authorization, automation wording (English and Turkish denials), rate limit, `minimum_interval_seconds`, `max_concurrency` and `follow_redirects`.
- Host classification `IN_SCOPE`, `OUT_OF_SCOPE`, `URL_SCOPE_ONLY`, `THIRD_PARTY_OR_UNKNOWN`; a host named only by a `url` entry is never probed, because host-level probing cannot enforce its scheme, port or path; exclusions win at any depth; wildcards match one level unless `--wildcard-depth any`.
- Explicit `--host` / `--hosts-file` targets with ports and IPv6, and `--no-discovery` for labs.
- ProjectDiscovery identity check, so the Python `httpx` client is never run by mistake.
- `triage`: Nuclei with individually reviewed template files only (no directories, OAST, headless, code, file or workflow templates), concurrency 1, no retries, redirects off; matches become `CANDIDATE`.
- `diff` between two runs (new, gone and changed targets; new and disappeared hosts), `verify` against `SHA256SUMS`, `review-queue.md` report.
- New signals for OpenAPI, GraphQL, phpMyAdmin, Jenkins, Grafana/Kibana titles, off-host redirects, CDN and CNAME (informational).
- Offline test suite with fake subfinder/httpx/nuclei executables that record what would have been sent.

### Removed

- Gowitness screenshots and the `--run-nuclei` flag.
- Flask dashboard; `serve` uses the standard library and binds to 127.0.0.1 only, serving the report files alone.

### Fixed

- httpx no longer follows redirects, so a probe cannot leave the authorized host.
- Out-of-scope lines in tool output are discarded instead of being reported.
- The admin-host rule matches the whole hostname label, not a substring.

## [1.0.0] - 2026-08-16

### Added

- Installable `lordms-recon` Python package and console command.
- HTML and JSON reports with technology and server metadata.
- Explicit `--run-nuclei` and `--screenshots` integrations.
- External-tool timeout and error reporting.
- Unit tests, GitHub Actions CI, security policy, and contribution guide.

### Changed

- Split domain validation, external tools, scoring, reporting, dashboard, and CLI orchestration into focused modules.
- Made active integrations opt-in.
- Added automatic `httpx`/`httpx-toolkit` executable detection.

### Fixed

- Prevented malformed httpx lines from desynchronizing target records and scoring results.
- Replaced broad exception handling with actionable failures.
- Updated Gowitness invocation to its current `scan file` command structure.
