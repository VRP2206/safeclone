"""Turn collected evidence into a verdict and a human-readable report."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .netlog import NetworkSummary
from .sandbox import ExecResult

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"
_ORDER = {PASS: 0, WARN: 1, FAIL: 2}

SENSITIVE_PREFIXES = (
    "/home/runner/.ssh", "/home/runner/.bashrc", "/home/runner/.profile", "/home/runner/.bash_profile",
    "/home/runner/.config/autostart", "/home/runner/.gitconfig", "/home/runner/.npmrc", "/home/runner/.pypirc",
    "/etc/", "/var/spool/cron", "/usr/", "/bin/", "/sbin/", "/lib",
)
EXPECTED_HOME_PREFIXES = ("/home/runner/.cache", "/home/runner/.npm", "/home/runner/.local", "/home/runner/.cargo")


@dataclass
class Finding:
    severity: str  # PASS / WARN / FAIL
    title: str
    detail: str = ""
    location: str = ""  # file:line for code findings, host for network ones


@dataclass
class Report:
    repo_url: str
    session_id: str
    created: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S %z"))
    clone_ok: bool = False
    executed: list[ExecResult] = field(default_factory=list)
    network: NetworkSummary = field(default_factory=NetworkSummary)
    file_changes: list[tuple[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        worst = PASS
        for f in self.findings:
            if _ORDER[f.severity] > _ORDER[worst]:
                worst = f.severity
        return worst


def analyse(report: Report, repo_host: str) -> None:
    net = report.network
    for r in net.blocked:
        report.findings.append(Finding(
            WARN, "Blocked network request",
            f"{r.get('method')} {r.get('host')}:{r.get('port')}{r.get('path', '')} during {r.get('phase')} phase",
            r.get("host", "")))
    for r in net.allowed:
        if r.get("phase") == "clone" and r.get("host") != repo_host:
            report.findings.append(Finding(WARN, "Unexpected host contacted during clone", r.get("host", ""),
                                           r.get("host", "")))
    for d in net.direct_attempts:
        report.findings.append(Finding(
            FAIL, "Tried to connect directly, bypassing the proxy",
            f"{d['proto']} to {d['dst']}:{d['port']} ({d['count']} packet(s))", f"{d['dst']}:{d['port']}"))

    for kind, path in report.file_changes:
        if path.startswith(SENSITIVE_PREFIXES):
            verb = {"A": "Created", "C": "Changed", "D": "Deleted"}.get(kind, kind)
            report.findings.append(Finding(FAIL, f"{verb} a sensitive file outside the repository", path, path))
        elif path.startswith("/home/runner/") and not path.startswith(EXPECTED_HOME_PREFIXES) and kind == "A":
            report.findings.append(Finding(WARN, "Wrote to the home directory", path, path))
        elif path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and kind == "A":
            report.findings.append(Finding(WARN, "Wrote to a temp directory", path, path))

    if not report.clone_ok:
        report.findings.append(Finding(WARN, "Clone failed", "See exec log for the git output."))
    if not report.executed:
        report.findings.append(Finding(
            PASS, "Repository was only cloned",
            "No repository code was executed in this run, so runtime behaviour was not tested."))


def write(report: Report, out_dir: Path, raw_logs: dict[str, str]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, text in raw_logs.items():
        (out_dir / name).write_text(text, encoding="utf-8")

    data = {
        "repo_url": report.repo_url, "session_id": report.session_id, "created": report.created,
        "verdict": report.verdict, "clone_ok": report.clone_ok,
        "findings": [asdict(f) for f in report.findings],
        "executed": [{k: v for k, v in asdict(e).items() if k != "output"} for e in report.executed],
        "network": {
            "proxy_requests": report.network.proxy_requests,
            "dns_queries": report.network.dns_queries,
            "direct_attempts": report.network.direct_attempts,
        },
        "file_changes": [{"kind": k, "path": p} for k, p in report.file_changes],
    }
    (out_dir / "report.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    (out_dir / "report.txt").write_text(render_text(report), encoding="utf-8")
    return out_dir / "report.txt"


def render_text(report: Report) -> str:
    L = []
    L.append("safeclone report")
    L.append("=" * 60)
    L.append(f"Repository : {report.repo_url}")
    L.append(f"Date       : {report.created}")
    L.append(f"Session    : {report.session_id}")
    L.append(f"VERDICT    : {report.verdict}")
    L.append("")

    order = sorted(report.findings, key=lambda f: -_ORDER[f.severity])
    L.append("Findings")
    L.append("-" * 60)
    for f in order:
        L.append(f"[{f.severity}] {f.title}")
        if f.detail:
            L.append(f"       {f.detail}")
    L.append("")

    L.append("Commands run in the sandbox")
    L.append("-" * 60)
    if not report.executed:
        L.append("(none)")
    for e in report.executed:
        status = "timed out" if e.timed_out else f"exit {e.exit_code}"
        L.append(f"$ {e.command}   [{status}, {e.duration:.1f}s]")
    L.append("")

    net = report.network
    L.append("Network")
    L.append("-" * 60)
    L.append(f"Requests through proxy : {len(net.proxy_requests)} ({len(net.blocked)} blocked)")
    for r in net.proxy_requests:
        mark = "allowed" if r.get("allowed") else "BLOCKED"
        L.append(f"  {mark:8} [{r.get('phase')}] {r.get('method')} {r.get('host')}:{r.get('port')}")
    L.append(f"DNS lookups            : {', '.join(net.dns_queries) or '(none)'}")
    L.append(f"Direct connections     : {len(net.direct_attempts)}")
    for d in net.direct_attempts:
        L.append(f"  {d['proto']} {d['dst']}:{d['port']}")
    L.append("")

    L.append("Files changed outside the repository")
    L.append("-" * 60)
    if not report.file_changes:
        L.append("(none)")
    for kind, path in report.file_changes[:200]:
        L.append(f"  {kind} {path}")
    if len(report.file_changes) > 200:
        L.append(f"  ... and {len(report.file_changes) - 200} more (see report.json)")
    L.append("")
    return "\n".join(L)
