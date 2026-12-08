"""Command-line interface for LordMs Recon.

Exit codes: 0 success, 1 diff found changes (only with --exit-code) or verify
failed, 2 usage/tool/scope-file error, 3 stopped by the scope gate.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .dashboard import launch_dashboard
from .diff import compare, has_changes, load_report, render_markdown
from .domain import parse_host_spec, validate_domain
from .external import (
    CommandLog,
    ToolError,
    parse_nuclei_candidates,
    review_template,
    run_httpx,
    run_nuclei,
    run_subfinder,
    tool_version,
    HTTPX_CANDIDATES,
)
from .models import RESEARCH_VALUES, Target
from .reporting import build_report, write_reports
from .runs import create_run, finalize_run, verify_sums
from .scope import IN_SCOPE, ScopeError, classify_host, decide_activity, load_scope
from .scoring import apply_content_length_anomalies, score_target

EXIT_OK, EXIT_CHANGES, EXIT_ERROR, EXIT_BLOCKED = 0, 1, 2, 3
MAX_HOSTS = 50_000


def _positive(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def _add_scope_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--scope", type=Path, help="Program scope.yaml (LordMs program-intake schema)")
    parser.add_argument("--wildcard-depth", choices=("one", "any"), default="one",
                        help="How deep '*.example.com' reaches. Default 'one' is the restrictive reading.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lordms-recon",
        description="Scope-gated reconnaissance and research-value prioritization for authorized testing.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scope = sub.add_parser("scope", help="Show the scope decision and classify hosts. Sends no traffic.")
    _add_scope_args(scope)
    scope.add_argument("--active", action="store_true", help="Evaluate the gate for active work")
    scope.add_argument("--rate-limit", type=_positive, help="Requests per second you intend to use")
    scope.add_argument("hosts", nargs="*", help="Hosts to classify")

    run = sub.add_parser("run", help="Passive discovery, then optional scope-gated HTTP probing")
    _add_scope_args(run)
    run.add_argument("-d", "--domain", action="append", default=[], help="Root domain for passive discovery (repeatable)")
    run.add_argument("--host", action="append", default=[], help="Extra host[:port] candidate (repeatable)")
    run.add_argument("--hosts-file", type=Path, help="File with one host[:port] per line")
    run.add_argument("--no-discovery", action="store_true", help="Skip subfinder; use only --host/--hosts-file")
    run.add_argument("--active", action="store_true", help="Probe IN_SCOPE hosts with httpx (requires --scope)")
    run.add_argument("--rate-limit", type=_positive, help="httpx requests per second (required with --active)")
    run.add_argument("--threads", type=_positive, default=5, help="httpx threads (default 5; capped by scope profile)")
    run.add_argument("--request-timeout", type=_positive, default=10, help="Per-request timeout in seconds")
    run.add_argument("--timeout", type=_positive, default=900, help="Per-tool timeout in seconds")
    run.add_argument("--output-root", type=Path, default=Path.cwd(), help="Parent folder for recon_<label>/")
    run.add_argument("--label", help="Folder label (default: program name or first domain)")
    run.add_argument("--subfinder-bin")
    run.add_argument("--httpx-bin", help=f"Default: first of {', '.join(HTTPX_CANDIDATES)}")
    run.add_argument("--serve", action="store_true", help="Serve the report on 127.0.0.1 after the run")
    run.add_argument("--port", type=_positive, default=5000)

    triage = sub.add_parser("triage", help="Run individually reviewed Nuclei templates on a finished run")
    _add_scope_args(triage)
    triage.add_argument("run_dir", type=Path, help="Folder of a finished run")
    triage.add_argument("-t", "--template", action="append", default=[], required=True,
                        help="One reviewed template file (repeatable). Directories are refused.")
    triage.add_argument("--rate-limit", type=_positive, help="Nuclei requests per second (required)")
    triage.add_argument("--min-value", choices=RESEARCH_VALUES, default="MEDIUM",
                        help="Lowest research value to include (default MEDIUM)")
    triage.add_argument("--timeout", type=_positive, default=900)
    triage.add_argument("--nuclei-bin")

    diff = sub.add_parser("diff", help="Compare two runs")
    diff.add_argument("old", type=Path)
    diff.add_argument("new", type=Path)
    diff.add_argument("--format", choices=("md", "json"), default="md")
    diff.add_argument("--exit-code", action="store_true", help="Exit 1 when anything changed")

    verify = sub.add_parser("verify", help="Check a run folder against its SHA256SUMS")
    verify.add_argument("run_dir", type=Path)

    serve = sub.add_parser("serve", help="Serve one run's report on 127.0.0.1")
    serve.add_argument("run_dir", type=Path)
    serve.add_argument("--port", type=_positive, default=5000)
    return parser


def _load_optional_scope(path: Path | None):
    return load_scope(path) if path else None


def _say(message: str) -> None:
    print(message, flush=True)


def _warn(message: str) -> None:
    print(f"[!] {message}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- scope


def cmd_scope(args: argparse.Namespace) -> int:
    scope = _load_optional_scope(args.scope)
    decision = decide_activity(scope, active=args.active, rate_limit=args.rate_limit)
    _say(decision.render(scope.program_name if scope else "(no scope file)"))
    for warning in scope.warnings if scope else []:
        _warn(warning)
    for host in args.hosts:
        result = classify_host(scope, parse_host_spec(host).host, wildcard_any_depth=args.wildcard_depth == "any")
        _say(f"{result.status:<24} {result.host:<40} {result.matched or '-':<32} {result.reason}")
    return EXIT_OK if not args.active or decision.allows_active else EXIT_BLOCKED


# --------------------------------------------------------------------------- run


def _read_hosts_file(path: Path) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"Cannot read hosts file {path}: {exc.strerror or exc}") from exc
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def _discover(root: str, args, log: CommandLog, run) -> list[str]:
    output = run_subfinder(root, binary=args.subfinder_bin, timeout=args.timeout, log=log)
    run.write_text(f"passive/subfinder-{root}.txt", output)
    found = set()
    for line in output.splitlines():
        try:
            host = validate_domain(line.strip())
        except ValueError:
            continue
        if host == root or host.endswith("." + root):
            found.add(host)
    return sorted(found)


def cmd_run(args: argparse.Namespace) -> int:
    scope = _load_optional_scope(args.scope)
    any_depth = args.wildcard_depth == "any"
    decision = decide_activity(scope, active=args.active, rate_limit=args.rate_limit)

    roots = [validate_domain(item) for item in args.domain]
    if not roots and not args.no_discovery and scope:
        roots = scope.wildcard_roots()
    specs = [parse_host_spec(item) for item in args.host]
    if args.hosts_file:
        specs += [parse_host_spec(item) for item in _read_hosts_file(args.hosts_file)]
    if args.no_discovery:
        roots = []
    if not roots and not specs:
        raise ValueError("Nothing to do: give --domain, a scope with wildcard entries, --host or --hosts-file")

    label = args.label or (scope.program_name if scope and scope.program_name else (roots[0] if roots else specs[0].host))
    run = create_run(args.output_root, label)
    log = CommandLog()
    warnings: list[str] = list(scope.warnings) if scope else []
    run.manifest.update({
        "command": "run",
        "scope": scope.summary() if scope else None,
        "activity": decision.to_dict(),
        "wildcard_depth": args.wildcard_depth,
        "roots": roots,
    })
    _say(decision.render(label))
    _say(f"[+] Run folder: {run.folder}")

    if args.active and not decision.allows_active:
        run.manifest.update({"commands": [], "warnings": warnings})
        finalize_run(run, outcome="blocked")
        _warn("Active work stopped by the scope gate. No traffic was sent.")
        return EXIT_BLOCKED

    try:
        discovered: dict[str, str] = {}
        for root in roots:
            found = _discover(root, args, log, run)
            for host in found:
                discovered.setdefault(host, f"subfinder:{root}")
            _say(f"[+] Passive discovery {root}: {len(found)} hosts")
        for spec in specs:
            discovered.setdefault(spec.host, "operator")
        if len(discovered) > MAX_HOSTS:
            raise ValueError(f"More than {MAX_HOSTS} hosts; narrow the roots")

        hosts = []
        for host, source in sorted(discovered.items()):
            result = classify_host(scope, host, wildcard_any_depth=any_depth).to_dict()
            result["source"] = source
            hosts.append(result)
        in_scope = {h["host"] for h in hosts if h["status"] == IN_SCOPE}
        run.write_json("hosts.json", hosts)
        _say(f"[+] Hosts: {len(hosts)} total, {len(in_scope)} in scope")

        targets: list[Target] = []
        if decision.allows_active and in_scope:
            probe_inputs = sorted({s.probe_input() for s in specs if s.host in in_scope}
                                  | {h for h in in_scope if h not in {s.host for s in specs}})
            threads = min(args.threads, decision.max_threads or args.threads)
            output = run_httpx(
                probe_inputs,
                binary=args.httpx_bin,
                rate_limit=args.rate_limit,
                threads=threads,
                request_timeout=args.request_timeout,
                timeout=args.timeout,
                log=log,
            )
            run.write_text("active/httpx.jsonl", output)
            targets, parse_warnings = parse_httpx(output, in_scope)
            warnings += parse_warnings
            for target in targets:
                score_target(target, in_scope)
            apply_content_length_anomalies(targets)
            targets.sort(key=lambda t: (-t.score, t.url))
            _say(f"[+] HTTP targets: {len(targets)}")
        elif args.active:
            _say("[*] No IN_SCOPE hosts to probe.")
        else:
            _say("[*] Passive run: no HTTP probing. Add --active with a scope file to probe.")

        report = build_report(label, hosts, targets, decision.to_dict())
        paths = write_reports(run, report)
        run.manifest.update({
            "commands": [record.to_dict() for record in log.records],
            "tool_versions": _versions(log),
            "counts": {"hosts": len(hosts), "in_scope": len(in_scope), "targets": len(targets)},
            "reports": paths,
            "warnings": warnings,
        })
        finalize_run(run, outcome="completed")
    except Exception as exc:
        run.manifest.update({"commands": [r.to_dict() for r in log.records], "warnings": warnings, "error": str(exc)})
        finalize_run(run, outcome="failed")
        raise

    for warning in warnings:
        _warn(warning)
    for name, rel in paths.items():
        _say(f"[+] {name}: {run.folder / rel}")
    if args.serve:
        _say(f"[+] Serving http://127.0.0.1:{args.port} (Ctrl+C to stop)")
        launch_dashboard(run.folder, args.port)
    return EXIT_OK


def parse_httpx(output: str, allowed_hosts: set[str]) -> tuple[list[Target], list[str]]:
    targets, warnings = [], []
    for number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError("record is not an object")
            target = Target.from_httpx(record)
            if target.host not in allowed_hosts:
                raise ValueError(f"host outside the probed scope: {target.host}")
            targets.append(target)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            warnings.append(f"Skipped httpx line {number}: {exc}")
    return targets, warnings


def _versions(log: CommandLog) -> dict[str, str]:
    seen = {}
    for record in log.records:
        if record.tool not in seen:
            seen[record.tool] = tool_version(record.argv[0])
    return seen


# --------------------------------------------------------------------------- triage


def cmd_triage(args: argparse.Namespace) -> int:
    scope = _load_optional_scope(args.scope)
    decision = decide_activity(scope, active=True, rate_limit=args.rate_limit)
    source = load_report(args.run_dir)
    label = f"{source['label']}"
    _say(decision.render(label))
    if not decision.allows_active:
        _warn("Triage stopped by the scope gate. No traffic was sent.")
        return EXIT_BLOCKED

    templates = [review_template(path) for path in args.template]
    floor = RESEARCH_VALUES.index(args.min_value)
    any_depth = args.wildcard_depth == "any"
    urls, hosts = [], set()
    for target in source["targets"]:
        if RESEARCH_VALUES.index(target.get("research_value", "LOW")) > floor:
            continue
        verdict = classify_host(scope, target["host"], wildcard_any_depth=any_depth)
        if verdict.status != IN_SCOPE:
            _warn(f"Skipping {target['url']}: now {verdict.status} under the current scope")
            continue
        urls.append(target["url"])
        hosts.add(target["host"])
    if not urls:
        _say("[*] No in-scope targets at or above the requested research value.")
        return EXIT_OK

    project_root = args.run_dir.resolve().parent.parent
    run = create_run(project_root, label, suffix="-triage")
    log = CommandLog()
    run.manifest.update({
        "command": "triage",
        "source_run": str(args.run_dir.resolve()),
        "scope": scope.summary() if scope else None,
        "activity": decision.to_dict(),
        "templates": [t.to_dict() for t in templates],
        "min_value": args.min_value,
    })
    try:
        output = run_nuclei(urls, templates, run.folder, binary=args.nuclei_bin,
                            rate_limit=args.rate_limit, timeout=args.timeout, log=log)
        candidates, warnings = parse_nuclei_candidates(output, hosts)
        run.write_json("candidates.json", candidates)
        run.manifest.update({
            "commands": [r.to_dict() for r in log.records],
            "tool_versions": _versions(log),
            "counts": {"urls": len(urls), "candidates": len(candidates)},
            "warnings": warnings,
        })
        finalize_run(run, outcome="completed")
    except Exception as exc:
        run.manifest.update({"commands": [r.to_dict() for r in log.records], "error": str(exc)})
        finalize_run(run, outcome="failed")
        raise
    for warning in warnings:
        _warn(warning)
    _say(f"[+] Candidates: {len(candidates)} (scanner signals, not validated) → {run.folder / 'candidates.json'}")
    return EXIT_OK


# --------------------------------------------------------------------------- utilities


def cmd_diff(args: argparse.Namespace) -> int:
    result = compare(load_report(args.old), load_report(args.new))
    _say(json.dumps(result, ensure_ascii=False, indent=2) if args.format == "json" else render_markdown(result))
    return EXIT_CHANGES if args.exit_code and has_changes(result) else EXIT_OK


def cmd_verify(args: argparse.Namespace) -> int:
    problems = verify_sums(args.run_dir)
    for problem in problems:
        _say(problem)
    if not problems:
        _say("OK: every file matches SHA256SUMS")
    return EXIT_CHANGES if problems else EXIT_OK


def cmd_serve(args: argparse.Namespace) -> int:
    _say(f"[+] Serving http://127.0.0.1:{args.port} (Ctrl+C to stop)")
    launch_dashboard(args.run_dir.resolve(), args.port)
    return EXIT_OK


COMMANDS = {"scope": cmd_scope, "run": cmd_run, "triage": cmd_triage, "diff": cmd_diff,
            "verify": cmd_verify, "serve": cmd_serve}


def entrypoint(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in {"-d", "--domain"}:
        _warn("LordMs Recon 2 uses subcommands. Try: lordms-recon run --scope scope.yaml -d example.com")
        return EXIT_ERROR
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (ToolError, ScopeError, ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(entrypoint())
