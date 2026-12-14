"""Turn collected evidence into a verdict and a human-readable report."""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .netlog import NetworkSummary
from .sandbox import ExecResult

INFO, PASS, WARN, FAIL = "INFO", "PASS", "WARN", "FAIL"
NOT_TESTED = "NOT TESTED"
_ORDER = {INFO: 0, PASS: 0, WARN: 1, FAIL: 2}
_MAX_FIELD = 300


def clean(value, limit: int = _MAX_FIELD) -> str:
    """Make a sandbox-controlled string safe to print.

    Anything outside printable ASCII (newlines, escape sequences, other
    control or Unicode trickery such as right-to-left overrides) is shown as
    an escape, so the code under test cannot draw a fake verdict in the
    terminal or forge lines in report.txt.
    """
    text = str(value)
    out = []
    for ch in text:
        o = ord(ch)
        if 0x20 <= o < 0x7F:
            out.append(ch)
        elif o < 0x100:
            out.append(f"\\x{o:02x}")
        else:
            out.append(f"\\u{o:04x}" if o < 0x10000 else f"\\U{o:08x}")
    s = "".join(out)
    return s if len(s) <= limit else s[:limit] + "...(cut)"

SENSITIVE_PREFIXES = (
    "/home/runner/.ssh", "/home/runner/.bashrc", "/home/runner/.profile", "/home/runner/.bash_profile",
    "/home/runner/.config/autostart", "/home/runner/.gitconfig", "/home/runner/.npmrc", "/home/runner/.pypirc",
    "/etc/", "/var/spool/cron", "/usr/", "/bin/", "/sbin/", "/lib",
)
EXPECTED_HOME_PREFIXES = ("/home/runner/.cache/", "/home/runner/.npm/", "/home/runner/.local/", "/home/runner/.cargo/")
# Under ~/.local, these still matter: ~/.local/bin is on PATH, and .pth /
# sitecustomize files run on every Python start.
SHADOW_TOOLS = {"git", "python", "python3", "pip", "pip3", "node", "npm", "npx", "sh", "bash", "timeout",
                "head", "tail", "cat", "env", "ls", "curl", "wget", "sudo"}
_PY_AUTORUN = re.compile(r"^/home/runner/\.local/lib/python[^/]*/site-packages/([^/]+\.pth|sitecustomize\.py|usercustomize\.py)$")


@dataclass
class Finding:
    severity: str  # INFO / PASS / WARN / FAIL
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
    static_summary: list[str] = field(default_factory=list)
    static_ran: bool = False
    runner_notes: str = ""

    @property
    def verdict(self) -> str:
        worst = PASS
        for f in self.findings:
            if _ORDER[f.severity] > _ORDER[worst]:
                worst = f.severity
        if worst == PASS and not any(e.exit_code == 0 and not e.timed_out for e in self.executed):
            return NOT_TESTED  # nothing ran, or every command failed: behaviour wasn't really tested
        return worst


def _host_matches(host: str, rules: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for rule in rules:
        rule = rule.lower()
        if rule.startswith("*."):
            if host == rule[2:] or host.endswith(rule[1:]):
                return True
        elif host == rule:
            return True
    return False


def analyse(report: Report, repo_host: str, allow: list[str] | None = None,
            gateway_isolated: bool = True, dns_leaks: bool = False,
            truncated_evidence: list[str] | None = None, unsafe_test_upstream: bool = False) -> None:
    net = report.network
    for which in net.overflow:
        report.findings.append(Finding(
            FAIL, f"Flooded the {which} log", "The code produced so much network activity that safeclone stopped "
            "recording new events. Treat this as an attempt to hide behaviour."))
    for what in truncated_evidence or []:
        report.findings.append(Finding(FAIL, "Evidence was cut off", f"The {what} hit its size limit, so later "
                                       "behaviour may be missing from this report."))
    if unsafe_test_upstream:
        report.findings.append(Finding(WARN, "SAFECLONE_UNSAFE_TEST_UPSTREAM is set",
                                       "Private-address and port checks in the proxy were off. This is for tests only."))
    allow = list(allow or []) + [repo_host]
    if dns_leaks:
        report.findings.append(Finding(
            WARN, "DNS can leave the sandbox on this Docker version",
            "Outside names resolved inside the sandbox (CVE-2024-29018). Code could have used DNS to send data "
            "out. Update Docker Desktop."))
    if not gateway_isolated:
        report.findings.append(Finding(
            INFO, "Docker host was reachable from the sandbox",
            "Docker is older than 27.1, so the sandbox could reach services on the Docker host."))
    for name in net.dns_queries:
        if "." in name.rstrip(".") and not _host_matches(name, allow):
            report.findings.append(Finding(WARN, "Looked up a host name directly (not through the proxy)",
                                           name, name))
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

    temp_writes: list[str] = []
    for kind, path in report.file_changes:
        if path.startswith(SENSITIVE_PREFIXES):
            verb = {"A": "Created", "C": "Changed", "D": "Deleted"}.get(kind, kind)
            report.findings.append(Finding(FAIL, f"{verb} a sensitive file outside the repository", path, path))
        elif path.startswith("/home/runner/.local/bin/") and path.rsplit("/", 1)[1] in SHADOW_TOOLS:
            report.findings.append(Finding(WARN, "Installed a command that shadows a common tool", path, path))
        elif _PY_AUTORUN.match(path) and kind in ("A", "C") and not path.endswith(("distutils-precedence.pth",)):
            report.findings.append(Finding(WARN, "Installed a file that runs on every Python start", path, path))
        elif path.startswith("/home/runner/") and not path.startswith(EXPECTED_HOME_PREFIXES) and kind == "A":
            report.findings.append(Finding(WARN, "Wrote to the home directory", path, path))
        elif path.startswith(("/tmp/", "/var/tmp/")) and kind == "A":
            temp_writes.append(path)
    if temp_writes:
        # Test runners and builds write here all the time; list it, don't alarm.
        shown = ", ".join(temp_writes[:5]) + (f" and {len(temp_writes) - 5} more" if len(temp_writes) > 5 else "")
        report.findings.append(Finding(INFO, f"Wrote {len(temp_writes)} file(s) to temp directories", shown))

    for e in report.executed:
        if e.timed_out:
            report.findings.append(Finding(INFO, "Command was stopped at the time limit", e.command))
        elif e.exit_code not in (0, None):
            report.findings.append(Finding(INFO, f"Command exited with code {e.exit_code}", e.command))

    if not report.clone_ok:
        report.findings.append(Finding(WARN, "Clone failed", "See clone.log for the git output."))
    if not report.executed:
        report.findings.append(Finding(
            INFO, "Repository was only cloned",
            "No repository code was executed in this run, so runtime behaviour was not tested."))
    elif not any(e.exit_code == 0 and not e.timed_out for e in report.executed):
        report.findings.append(Finding(
            INFO, "No command finished successfully",
            "Every command failed or timed out, so runtime behaviour was only partly tested."))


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
        "static_summary": report.static_summary,
        "runner_notes": report.runner_notes,
    }
    (out_dir / "report.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    (out_dir / "report.txt").write_text(render_text(report), encoding="utf-8")
    return out_dir / "report.txt"


def render_text(report: Report) -> str:
    L = []
    L.append("safeclone report")
    L.append("=" * 60)
    L.append(f"Repository : {clean(report.repo_url)}")
    L.append(f"Date       : {report.created}")
    L.append(f"Session    : {report.session_id}")
    L.append(f"VERDICT    : {report.verdict}")
    L.append("")

    order = sorted(report.findings, key=lambda f: -_ORDER[f.severity])
    L.append("Findings")
    L.append("-" * 60)
    for f in order:
        L.append(f"[{f.severity}] {clean(f.title)}")
        if f.location:
            L.append(f"       at {clean(f.location)}")
        if f.detail:
            L.append(f"       {clean(f.detail)}")
    L.append("")

    if report.static_summary:
        L.append("Static scan")
        L.append("-" * 60)
        L.extend(report.static_summary)
        L.append("")

    L.append("Commands run in the sandbox")
    L.append("-" * 60)
    if not report.executed:
        L.append("(none)")
    for e in report.executed:
        status = "timed out" if e.timed_out else f"exit {e.exit_code}"
        L.append(f"$ {clean(e.command)}   [{status}, {e.duration:.1f}s]")
        tail = [ln for ln in (e.output or "").rstrip("\n").split("\n") if ln.strip()][-8:]
        if tail:
            L.append("    (last lines of output, written by the repository's code: untrusted)")
        for ln in tail:
            L.append(f"    | {clean(ln, 200)}")
    L.append("")

    net = report.network
    L.append("Network")
    L.append("-" * 60)
    L.append(f"Requests through proxy : {len(net.proxy_requests)} ({len(net.blocked)} blocked)")
    for r in net.proxy_requests:
        mark = "allowed" if r.get("allowed") else "BLOCKED"
        L.append(f"  {mark:8} [{clean(r.get('phase'), 20)}] {clean(r.get('method'), 20)} "
                 f"{clean(r.get('host'))}:{clean(r.get('port'), 10)}")
    L.append(f"DNS lookups            : {', '.join(clean(n) for n in net.dns_queries) or '(none)'}")
    L.append(f"Direct connections     : {len(net.direct_attempts)}")
    for d in net.direct_attempts:
        L.append(f"  {clean(d['proto'], 10)} {clean(d['dst'])}:{clean(d['port'], 10)}")
    L.append("")

    if report.runner_notes:
        L.append("Notes from the AI runner (written while reading untrusted repository content)")
        L.append("-" * 60)
        for line in report.runner_notes.split("\n")[:300]:
            L.append("  " + clean(line, 500))
        L.append("")

    L.append("Files changed outside the repository")
    L.append("-" * 60)
    expected = [c for c in report.file_changes if c[1].startswith(EXPECTED_HOME_PREFIXES)
                or c[1] in ("/home/runner", "/home/runner/.cache", "/home/runner/.local", "/home/runner/.npm", "/home")]
    shown = [c for c in report.file_changes if c not in expected]
    if not shown:
        L.append("(none)")
    for kind, path in shown[:200]:
        L.append(f"  {clean(kind, 2)} {clean(path)}")
    if len(shown) > 200:
        L.append(f"  ... and {len(shown) - 200} more (see report.json)")
    if expected:
        L.append(f"  (+ {len(expected)} changes in package-manager caches such as ~/.cache/pip, listed in report.json)")
    L.append("")
    return "\n".join(L)
