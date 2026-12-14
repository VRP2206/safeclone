"""Long-lived sandbox sessions, driven step by step.

`safeclone git clone` does everything in one go. A session splits the same
work into steps so that something else, such as an AI agent following the
README, can decide which commands to run:

    safeclone session start <url>          clone, snapshot, static scan
    safeclone session exec <id> -- <cmd>   run one command inside the sandbox
    safeclone session read <id> <path>     show a file from the repository
    safeclone session finish <id>          collect evidence, write the report, tear down

State lives in ~/.safeclone/sessions/<id>/ (or $SAFECLONE_HOME). The
containers keep running between steps.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from dataclasses import asdict
from pathlib import Path

from . import docker, netlog, report as rpt, sandbox, scanner
from .report import Finding, clean
from .sandbox import ExecResult
from .urls import RepoURL

SESSION_ID = re.compile(r"^[0-9a-f]{8}$")
MAX_DISPLAY = 30_000
_STATE_KEYS = ("gateway_isolated", "dns_leaks", "sinkhole_ok", "unsafe_test_upstream", "proxy_network", "runtime")


class SessionError(RuntimeError):
    pass


def home() -> Path:
    return Path(os.environ.get("SAFECLONE_HOME") or Path.home() / ".safeclone")


def session_dir(sid: str) -> Path:
    if not SESSION_ID.match(sid or ""):
        raise SessionError(f"not a session id: {sid!r}")
    return home() / "sessions" / sid


def _save(state: dict) -> None:
    d = session_dir(state["id"])
    tmp = d / "state.json.tmp"
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    tmp.replace(d / "state.json")


def load(sid: str) -> dict:
    p = session_dir(sid) / "state.json"
    if not p.exists():
        raise SessionError(f"no such session: {sid}")
    return json.loads(p.read_text(encoding="utf-8"))


def _box(state: dict) -> sandbox.Session:
    s = sandbox.Session(id=state["id"], log=lambda *_: None)
    s.started = True
    for k in _STATE_KEYS:
        if k in state:
            setattr(s, k, state[k])
    s.truncated_evidence = list(state.get("truncated_evidence", []))
    return s


def clean_block(text: str, limit: int = MAX_DISPLAY) -> str:
    """Like report.clean, but keeps newlines and tabs, and keeps the end of long output."""
    if len(text) > limit:
        text = f"[... {len(text) - limit} earlier characters not shown ...]\n" + text[-limit:]
    return "\n".join(clean(line, limit).replace("\\x09", "\t") for line in text.split("\n"))


def start(repo: RepoURL, *, allow_extra: list[str], default_allow: bool = True, osv: bool = True,
          static: bool = True, runtime: str | None = None, log=print) -> dict:
    box = sandbox.Session(runtime=runtime, log=log)
    d = session_dir(box.id)
    d.mkdir(parents=True, exist_ok=False)
    state = {"id": box.id, "repo": asdict(repo), "created": time.strftime("%Y-%m-%d %H:%M:%S %z"),
             "status": "starting", "executed": [], "findings": [], "static_summary": [], "clone_ok": False,
             "allow": [], "static_ran": False}
    _save(state)
    try:
        log(f"Starting sandbox {box.id}...")
        box.start()
        log(f"Cloning {repo.url} inside the sandbox...")
        res = box.clone(repo.url, repo.host)
        (d / "clone.log").write_text(res.output, encoding="utf-8")
        state["clone_ok"] = res.exit_code == 0
        if state["clone_ok"]:
            box.snapshot(d / "repo.tar")
            if static:
                log("Scanning the code (static scan)...")
                scan = scanner.scan_tar(d / "repo.tar", osv=osv)
                state["findings"] = [asdict(f) for f in scan.findings]
                state["static_summary"] = scanner.summary_lines(scan)
                state["static_ran"] = True
            state["allow"] = (list(sandbox.DEFAULT_RUN_ALLOW) if default_allow else []) + list(allow_extra)
            box.set_policy("run", state["allow"])
        state["status"] = "running" if state["clone_ok"] else "clone-failed"
    except Exception:
        box.teardown()
        state["status"] = "error"
        _save(state)
        raise
    for k in _STATE_KEYS:
        state[k] = getattr(box, k)
    state["truncated_evidence"] = box.truncated_evidence
    _save(state)
    return state


def static_verdict(state: dict) -> str:
    worst = rpt.PASS
    for f in state.get("findings", []):
        if rpt._ORDER[f["severity"]] > rpt._ORDER[worst]:
            worst = f["severity"]
    return worst


def exec_cmd(sid: str, command: str, timeout: int = 300) -> ExecResult:
    state = load(sid)
    if state.get("status") != "running":
        raise SessionError(f"session {sid} is not running (status: {state.get('status')})")
    if len(state["executed"]) >= 200:
        raise SessionError("this session has reached its limit of 200 commands")
    timeout = max(1, min(int(timeout), 1800))
    box = _box(state)
    r = box.exec(command, timeout=timeout)
    n = len(state["executed"]) + 1
    (session_dir(sid) / f"exec-{n}.log").write_text(f"$ {command}\n{r.output}", encoding="utf-8")
    state = load(sid)  # re-read: keep this step's write minimal
    state["executed"].append({k: v for k, v in asdict(r).items() if k != "output"})
    _save(state)
    return r


def read_file(sid: str, path: str, limit: int = 200_000) -> str:
    state = load(sid)
    if state.get("status") != "running":
        raise SessionError(f"session {sid} is not running")
    if path.startswith("/") or ".." in Path(path).parts:
        raise SessionError("path must be relative to the repository")
    box = _box(state)
    r = box.exec(f"head -c {int(limit)} -- {sandbox._sh_quote(path)}", timeout=30)
    if r.exit_code != 0:
        raise SessionError(f"could not read {path}: {r.output.strip()[:200]}")
    return r.output


def finish(sid: str, *, notes: str = "", report_root: Path | None = None) -> tuple[rpt.Report, Path, str]:
    state = load(sid)
    repo = RepoURL(**state["repo"])
    d = session_dir(sid)
    box = _box(state)
    rep = rpt.Report(repo_url=repo.url, session_id=sid, created=state["created"], clone_ok=state["clone_ok"])
    rep.findings = [Finding(**f) for f in state.get("findings", [])]
    rep.static_summary = state.get("static_summary", [])
    rep.static_ran = state.get("static_ran", False)
    rep.executed = [ExecResult(output="", **e) for e in state.get("executed", [])]
    raw: dict[str, str] = {}
    for f in sorted(d.glob("exec-*.log")) + [d / "clone.log"]:
        if f.exists():
            raw[f.name] = f.read_text(encoding="utf-8", errors="replace")
    try:
        if state.get("status") == "running":
            raw["processes.txt"] = box.processes()
            raw["proxy.jsonl"] = box.proxy_log()
            raw["packets.jsonl"] = box.tap_log()
            rep.network = netlog.summarize(raw["proxy.jsonl"], raw["packets.jsonl"], box.proxy_ips())
            rep.file_changes = box.file_changes()
    finally:
        box.teardown()
    rpt.analyse(rep, repo.host, allow=state.get("allow", []),
                gateway_isolated=state.get("gateway_isolated", False), dns_leaks=state.get("dns_leaks", False),
                truncated_evidence=box.truncated_evidence, unsafe_test_upstream=state.get("unsafe_test_upstream", False))
    if notes:
        rep.runner_notes = notes[:20_000]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = (report_root or Path("safeclone-reports")).resolve() / f"{repo.name}-{stamp}"
    txt = rpt.write(rep, out, raw)
    state["status"] = "finished"
    state["report"] = str(txt)
    state["verdict"] = rep.verdict
    _save(state)
    return rep, txt, state["status"]


def copy_out(sid: str, dest: Path) -> None:
    from .quarantine import safe_extract
    state = load(sid)
    if state.get("status") != "finished":
        raise SessionError("finish the session (and read the report) before copying")
    if state.get("verdict") == rpt.FAIL:
        raise SessionError("the verdict is FAIL; safeclone will not copy this repository")
    safe_extract(session_dir(sid) / "repo.tar", dest, repo_url=state["repo"]["url"])
    state["copied_to"] = str(dest)
    _save(state)


def abort(sid: str) -> None:
    state = load(sid)
    _box(state).teardown()
    state["status"] = "aborted"
    _save(state)


def remove(sid: str) -> None:
    d = session_dir(sid)
    state = load(sid)
    if state.get("status") == "running":
        abort(sid)
    shutil.rmtree(d)


def list_sessions() -> list[dict]:
    root = home() / "sessions"
    out = []
    if root.is_dir():
        for d in sorted(root.iterdir()):
            try:
                st = load(d.name)
                out.append({"id": st["id"], "repo": st["repo"]["url"], "status": st.get("status"),
                             "created": st.get("created"), "verdict": st.get("verdict")})
            except Exception:
                continue
    return out
