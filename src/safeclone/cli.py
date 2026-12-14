"""Command line entry point.

    safeclone git clone <url> [directory] [options]
    safeclone doctor
    safeclone cleanup
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, docker, netlog, report as rpt, sandbox, scanner
from .quarantine import ExtractError, safe_extract, symlink_warning
from .urls import RepoURLError, parse_repo_url


def _log(msg: str) -> None:
    print(f"[safeclone] {msg}", file=sys.stderr, flush=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="safeclone", description="Clone and test untrusted git repositories in an isolated sandbox.")
    p.add_argument("--version", action="version", version=f"safeclone {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("git", help="git-style commands")
    gsub = g.add_subparsers(dest="gitcmd", required=True)
    c = gsub.add_parser("clone", help="clone a repository into the sandbox, test it, then optionally copy it out")
    c.add_argument("url")
    c.add_argument("directory", nargs="?")
    c.add_argument("--exec", dest="execs", action="append", default=[], metavar="CMD",
                   help="run CMD inside the sandbox after cloning (repeatable)")
    c.add_argument("--allow", action="append", default=[], metavar="HOST",
                   help="extra host the code may reach while running (repeatable, *.example.com allowed)")
    c.add_argument("--no-default-allow", action="store_true",
                   help="do not allow package registries while the code runs")
    c.add_argument("--timeout", type=int, default=900, help="seconds per command (default 900)")
    c.add_argument("--runtime", help="container runtime, e.g. runsc for gVisor")
    c.add_argument("--report-dir", type=Path, help="where to write the report (default ./safeclone-reports)")
    c.add_argument("--yes", action="store_true", help="copy the repository out without asking, unless the verdict is FAIL")
    c.add_argument("--no-copy", action="store_true", help="never copy the repository out, only produce the report")
    c.add_argument("--offline", action="store_true",
                   help="skip the online check of dependency names against the OSV malicious-package database")
    c.add_argument("--no-static", action="store_true", help="skip the static scan")
    c.add_argument("--scan-timeout", type=int, default=600, help="seconds the static scan may take (default 600)")

    ss = sub.add_parser("session", help="step-by-step sandbox sessions (used by the /safeclone Claude skill)")
    ssub = ss.add_subparsers(dest="sesscmd", required=True)
    st = ssub.add_parser("start", help="clone into a new sandbox and run the static scan; prints the session id")
    st.add_argument("url")
    st.add_argument("--allow", action="append", default=[], metavar="HOST")
    st.add_argument("--no-default-allow", action="store_true")
    st.add_argument("--offline", action="store_true")
    st.add_argument("--runtime")
    st.add_argument("--json", action="store_true", help="print the session state as JSON")
    ex = ssub.add_parser("exec", help="run one shell command inside the sandbox")
    ex.add_argument("id")
    ex.add_argument("--timeout", type=int, default=300)
    ex.add_argument("--command-file", type=Path,
                    help="read the command from this file (safest: no shell quoting on the host)")
    ex.add_argument("command", nargs="*", help="-- '<command>' (exactly one quoted argument)")
    rd = ssub.add_parser("read", help="print a file from the repository")
    rd.add_argument("id")
    rd.add_argument("path", nargs="?")
    rd.add_argument("--path-file", type=Path, help="read the path from this file")
    fi = ssub.add_parser("finish", help="collect evidence, write the report and stop the sandbox")
    fi.add_argument("id")
    fi.add_argument("--notes-file", type=Path, help="notes from whoever ran the commands, added to the report")
    fi.add_argument("--report-dir", type=Path)
    cp = ssub.add_parser("copy", help="copy the clean clone (taken before any code ran) to DEST")
    cp.add_argument("id")
    cp.add_argument("dest", type=Path)
    ab = ssub.add_parser("abort", help="stop a session's sandbox without a report")
    ab.add_argument("id")
    ssub.add_parser("list", help="list sessions")
    sc = sub.add_parser("setup-claude", help="install the /safeclone skill and runner agent into ~/.claude")
    sc.add_argument("--dir", type=Path, default=Path.home() / ".claude", help="Claude config folder")
    sub.add_parser("mcp", help="run the MCP server (sandbox exec/read tools) for the /safeclone runner agent")

    sub.add_parser("doctor", help="check that Docker is installed and running, and build images")
    sub.add_parser("cleanup", help="remove sandbox containers left behind by interrupted runs")
    return p


def cmd_doctor() -> int:
    try:
        version = docker.check_daemon()
        _log(f"Docker {version} is running.")
        for kind in ("monitor", "sandbox"):
            _log(f"{kind} image: {docker.ensure_image(kind, _log)}")
    except docker.DockerError as exc:
        _log(str(exc))
        return 1
    _log("All good.")
    return 0


def cmd_clone(args) -> int:
    try:
        repo = parse_repo_url(args.url)
    except RepoURLError as exc:
        _log(f"Refusing URL: {exc}")
        return 2

    dest = Path(args.directory or repo.name).resolve()
    if dest.exists() and not args.no_copy:
        _log(f"Destination already exists: {dest}")
        return 2

    try:
        docker.check_daemon()
    except docker.DockerError as exc:
        _log(str(exc))
        return 1

    stamp = time.strftime("%Y%m%d-%H%M%S")
    report_dir = (args.report_dir or Path("safeclone-reports")).resolve() / f"{repo.name}-{stamp}"
    session = sandbox.Session(runtime=args.runtime, log=_log)
    rep = rpt.Report(repo_url=repo.url, session_id=session.id)
    raw: dict[str, str] = {}
    allow: list[str] = []

    with tempfile.TemporaryDirectory(prefix="safeclone-") as tmp:
        tar_path = Path(tmp) / "repo.tar"
        try:
            _log(f"Starting sandbox {session.id}...")
            session.start()

            _log(f"Cloning {repo.url} inside the sandbox...")
            res = session.clone(repo.url, repo.host)
            raw["clone.log"] = res.output
            rep.clone_ok = res.exit_code == 0
            if rep.clone_ok:
                session.snapshot(tar_path)  # pristine copy, before anything runs
                if not args.no_static:
                    _log("Scanning the code (static scan)...")
                    scan = scanner.scan_tar(tar_path, osv=not args.offline, deadline=args.scan_timeout)
                    rep.findings.extend(scan.findings)
                    rep.static_summary = scanner.summary_lines(scan)
                    rep.static_ran = True

                allow = ([] if args.no_default_allow else list(sandbox.DEFAULT_RUN_ALLOW)) + args.allow
                session.set_policy("run", allow)
                for i, cmd in enumerate(args.execs, 1):
                    _log(f"Running in sandbox: {cmd}")
                    r = session.exec(cmd, timeout=args.timeout)
                    rep.executed.append(r)
                    raw[f"exec-{i}.log"] = f"$ {cmd}\n{r.output}"

            raw["processes.txt"] = session.processes()
            raw["proxy.jsonl"] = session.proxy_log()
            raw["packets.jsonl"] = session.tap_log()
            rep.network = netlog.summarize(raw["proxy.jsonl"], raw["packets.jsonl"], session.proxy_ips())
            rep.file_changes = session.file_changes()
        except docker.DockerError as exc:
            _log(f"Sandbox error: {exc}")
            return 1
        except KeyboardInterrupt:
            _log("Interrupted.")
            return 130
        finally:
            session.teardown()

        rpt.analyse(rep, repo.host, allow=allow if rep.clone_ok else [],
                    gateway_isolated=session.gateway_isolated, dns_leaks=session.dns_leaks,
                    truncated_evidence=session.truncated_evidence,
                    unsafe_test_upstream=session.unsafe_test_upstream)
        txt = rpt.write(rep, report_dir, raw)
        print(rpt.render_text(rep))
        _log(f"Report saved to {txt}")

        if not rep.clone_ok or args.no_copy:
            return 0 if rep.verdict != rpt.FAIL else 3
        if rep.verdict == rpt.FAIL:
            _log("Verdict is FAIL: the repository was NOT copied to your machine.")
            return 3
        if not args.yes:
            if not sys.stdin.isatty():
                _log("Not copying (no terminal to confirm). Re-run with --yes to copy automatically.")
                return 0
            answer = input(f"Verdict {rep.verdict}. Copy the repository to {dest}? [y/N] ").strip().lower()
            if answer not in ("y", "yes"):
                _log("Not copied.")
                return 0
        try:
            missing = safe_extract(tar_path, dest, repo_url=repo.url)
        except (ExtractError, OSError) as exc:
            _log(f"Could not copy the repository safely: {exc}")
            return 1
        _log(f"Copied the clean clone (taken before any code ran) to {dest}")
        if missing:
            _log(symlink_warning(missing))
        if rep.verdict == rpt.WARN:
            _log("Note: the verdict was WARN. Read the report before running anything.")
    return 0


VERDICT_EXIT = {rpt.PASS: 0, rpt.FAIL: 3, rpt.WARN: 4, rpt.NOT_TESTED: 5}


def _read_small(path: Path, limit: int = 64_000) -> str:
    if not path.is_file() or path.stat().st_size > limit:
        raise OSError(f"{path} is not a small regular file")
    return path.read_text(encoding="utf-8").strip("\n")


def cmd_session(args) -> int:
    from . import sessions
    try:
        if args.sesscmd != "list":
            sessions.expire_old(log=_log)
        if args.sesscmd == "start":
            repo = parse_repo_url(args.url)
            docker.check_daemon()
            state = sessions.start(repo, allow_extra=args.allow, default_allow=not args.no_default_allow,
                                   osv=not args.offline, runtime=args.runtime, log=_log)
            verdict = sessions.static_verdict(state)
            if args.json:
                print(json.dumps({**state, "static_verdict": verdict}, indent=2))
            else:
                print(f"SESSION_ID={state['id']}")
                print(f"STATUS={state['status']}")
                print(f"STATIC_VERDICT={verdict}")
                lines = list(state.get("static_summary", []))
                for f in sorted(state.get("findings", []), key=lambda f: -rpt._ORDER[f["severity"]]):
                    if f["severity"] in (rpt.WARN, rpt.FAIL):
                        lines.append(f"[{f['severity']}] {f['title']} at {f['location']}: {f['detail'][:160]}")
                print(sessions.wrap_untrusted("\n".join(lines)))
            if state["status"] != "running":
                return 1
            return 3 if verdict == rpt.FAIL else 0
        if args.sesscmd == "exec":
            cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
            if args.command_file:
                if cmd:
                    _log("give either --command-file or a command, not both")
                    return 2
                command = _read_small(args.command_file)
            elif len(cmd) == 1:
                command = cmd[0]
            else:
                _log("give the command as ONE quoted argument after --, or use --command-file "
                     "(several arguments are refused so that '&&' or ';' can never run on this machine)")
                return 2
            r = sessions.exec_cmd(args.id, command, timeout=args.timeout)
            status = "TIMED OUT" if r.timed_out else f"EXIT CODE {r.exit_code}"
            print(f"[{status} after {r.duration:.1f}s]")
            print(sessions.wrap_untrusted(r.output))
            return 0
        if args.sesscmd == "read":
            if bool(args.path) == bool(args.path_file):
                _log("give either a path or --path-file")
                return 2
            path = _read_small(args.path_file, 2000) if args.path_file else args.path
            print(sessions.wrap_untrusted(sessions.read_file(args.id, path), limit=200_000))
            return 0
        if args.sesscmd == "finish":
            root = (args.report_dir or Path("safeclone-reports"))
            notes = sessions.read_notes(args.notes_file, root) if args.notes_file else ""
            rep, txt, _ = sessions.finish(args.id, notes=notes, report_root=root)
            print(f"VERDICT={rep.verdict}")
            print(f"REPORT={txt}")
            print(sessions.wrap_untrusted(rpt.render_text(rep), limit=200_000))
            return VERDICT_EXIT.get(rep.verdict, 1)
        if args.sesscmd == "copy":
            missing = sessions.copy_out(args.id, args.dest)
            _log(f"Copied the clean clone (taken before any code ran) to {args.dest}")
            if missing:
                _log(symlink_warning(missing))
            return 0
        if args.sesscmd == "abort":
            sessions.abort(args.id)
            _log("Sandbox stopped.")
            return 0
        if args.sesscmd == "list":
            for row in sessions.list_sessions():
                print(f"{row['id']}  {row['status']:<12} {row.get('verdict') or '':<11} {row['created']}  "
                      f"{rpt.clean(row['repo'])}")
            return 0
    except (sessions.SessionError, RepoURLError, docker.DockerError, ExtractError, OSError) as exc:
        _log(f"Error: {rpt.clean(str(exc), 400)}")
        return 1
    return 2


def cmd_setup_claude(base: Path) -> int:
    import shutil as _sh
    import sys as _sys
    from importlib import resources
    src = Path(str(resources.files("safeclone") / "claude"))
    pairs = [(src / "skills" / "safeclone" / "SKILL.md", base / "skills" / "safeclone" / "SKILL.md"),
             (src / "agents" / "safeclone-runner.md", base / "agents" / "safeclone-runner.md")]
    for a, b in pairs:
        b.parent.mkdir(parents=True, exist_ok=True)
        _sh.copyfile(a, b)
        _log(f"Installed {b}")
    import subprocess as _sp
    exe = _sh.which("safeclone")
    if not exe:
        _log("Note: the safeclone command is not on your PATH. The /safeclone skill runs it, so install "
             "safeclone with pipx, or add this folder to PATH: "
             + str(Path(_sys.executable).parent))
    argv = [exe, "mcp"] if exe else [_sys.executable, "-m", "safeclone", "mcp"]
    _log("Now register the sandbox tools with Claude Code (once), then restart Claude Code:")
    if _sys.platform == "win32":
        print("claude mcp add --scope user safeclone -- " + _sp.list2cmdline(argv))
    else:
        import shlex as _shlex
        print("claude mcp add --scope user safeclone -- " + " ".join(_shlex.quote(a) for a in argv))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "session":
        return cmd_session(args)
    if args.cmd == "setup-claude":
        return cmd_setup_claude(args.dir)
    if args.cmd == "mcp":
        from .mcp_server import serve
        return serve()
    if args.cmd == "doctor":
        return cmd_doctor()
    if args.cmd == "cleanup":
        try:
            n = sandbox.cleanup_stale()
        except docker.DockerError as exc:
            _log(str(exc))
            return 1
        _log(f"Removed {n} leftover container(s).")
        return 0
    if args.cmd == "git" and args.gitcmd == "clone":
        return cmd_clone(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
