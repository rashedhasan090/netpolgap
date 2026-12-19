"""Command-line interface for netpolgap."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .analyzer import SEVERITY_RANK, Finding, ReachabilityResult, analyze_cluster, check_reachability
from .model import ClusterModel, load_manifests


def _format_findings_text(cluster: ClusterModel, findings: list[Finding]) -> str:
    lines: list[str] = [
        f"netpolgap {__version__}: scanned {len(cluster.policies)} NetworkPolicy(s), "
        f"{len(cluster.workloads)} workload(s), {len(cluster.namespaces)} namespace(s)"
    ]
    if cluster.parse_errors:
        lines.append("")
        for fname, err in cluster.parse_errors:
            lines.append(f"[PARSE ERROR] {fname}: {err}")
    if not findings:
        lines.append("No NetworkPolicy gaps found.")
        return "\n".join(lines)
    counts = {"error": 0, "warn": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append(
        f"Found {len(findings)} issue(s): {counts['error']} error, {counts['warn']} warn, {counts['info']} info"
    )
    lines.append("")
    for f in findings:
        lines.append(f"[{f.severity.upper()}] {f.rule_id}  {f.loc}  ({f.subject})")
        lines.append(f"  {f.message}")
        if f.hint:
            lines.append(f"  hint: {f.hint}")
    return "\n".join(lines)


def _format_findings_md(cluster: ClusterModel, findings: list[Finding]) -> str:
    bt = chr(96)
    lines: list[str] = [
        "## netpolgap report",
        "",
        f"Scanned **{len(cluster.policies)}** NetworkPolicy(s), **{len(cluster.workloads)}** workload(s), **{len(cluster.namespaces)}** namespace(s).",
        "",
    ]
    if not findings:
        lines.append("No NetworkPolicy gaps found.")
        return "\n".join(lines)
    lines.append("| Severity | Rule | Location | Subject | Details |")
    lines.append("| --- | --- | --- | --- | --- |")
    for f in findings:
        msg = f.message.replace("|", "\\|")
        lines.append(
            f"| {bt}{f.severity}{bt} | {bt}{f.rule_id}{bt} | {bt}{f.loc}{bt} | {bt}{f.subject}{bt} | {msg} |"
        )
    return "\n".join(lines)


def _format_reachability_text(res: ReachabilityResult) -> str:
    verdict = "ALLOWED" if res.allowed else "DENIED"
    port_str = f":{res.port}/{res.protocol}" if res.port is not None else f" ({res.protocol})"
    lines = [
        f"{verdict}  {res.source} -> {res.destination}{port_str}",
        f"  Egress  ({res.egress.endpoint}): {'ALLOW' if res.egress.allowed else 'DENY'} [{res.egress.mode}] - {res.egress.reason}",
    ]
    for mr in res.egress.matched_rules:
        lines.append(f"    matched: {mr}")
    lines.append(
        f"  Ingress ({res.ingress.endpoint}): {'ALLOW' if res.ingress.allowed else 'DENY'} [{res.ingress.mode}] - {res.ingress.reason}"
    )
    for mr in res.ingress.matched_rules:
        lines.append(f"    matched: {mr}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netpolgap",
        description="Offline Kubernetes NetworkPolicy semantic analyzer and pod-to-pod reachability replayer.",
    )
    p.add_argument("paths", nargs="+", help="YAML/JSON manifest files, directories, or '-' for stdin")
    p.add_argument("--format", choices=("text", "json", "md"), default="text", help="Output format (default: text)")
    p.add_argument(
        "--fail-on",
        choices=("error", "warn", "info"),
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity",
    )
    p.add_argument(
        "--no-workload-checks",
        action="store_true",
        help="Skip workload coverage / orphan / port-mismatch checks (policy-only lint)",
    )
    p.add_argument("--from", dest="src", default=None, help="Reachability query source: ns/workload or IP")
    p.add_argument("--to", dest="dst", default=None, help="Reachability query destination: ns/workload or IP")
    p.add_argument("--port", default=None, help="Reachability query port (number or named port)")
    p.add_argument("--proto", default="TCP", choices=("TCP", "UDP", "SCTP"), help="Protocol for reachability query")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    stdin_text = sys.stdin.read() if "-" in args.paths else None
    cluster = load_manifests(args.paths, stdin_text=stdin_text)

    if args.src or args.dst:
        if not (args.src and args.dst):
            parser.error("Reachability query requires both --from and --to.")
        port_val: int | str | None = None
        if args.port is not None:
            port_val = int(args.port) if args.port.isdigit() else args.port
        try:
            res = check_reachability(cluster, args.src, args.dst, port=port_val, proto=args.proto)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(json.dumps(res.to_dict(), indent=2))
        else:
            print(_format_reachability_text(res))
        return 0 if res.allowed else 1

    findings = analyze_cluster(cluster, check_workloads=not args.no_workload_checks)
    if args.format == "json":
        payload = {
            "version": __version__,
            "summary": {
                "policies": len(cluster.policies),
                "workloads": len(cluster.workloads),
                "namespaces": len(cluster.namespaces),
                "findings": len(findings),
                "errors": sum(1 for f in findings if f.severity == "error"),
                "warnings": sum(1 for f in findings if f.severity == "warn"),
                "info": sum(1 for f in findings if f.severity == "info"),
            },
            "parse_errors": [{"file": fn, "error": err} for fn, err in cluster.parse_errors],
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    elif args.format == "md":
        print(_format_findings_md(cluster, findings))
    else:
        print(_format_findings_text(cluster, findings))

    if cluster.parse_errors and args.fail_on is not None:
        return 2
    if args.fail_on is not None:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings):
            return 2
    return 0
