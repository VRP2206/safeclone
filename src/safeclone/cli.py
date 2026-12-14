"""Command line entry point.

    safeclone git clone <url> [directory] [options]
    safeclone doctor
    safeclone cleanup
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, docker, netlog, report as rpt, sandbox, scanner
from .quarantine import ExtractError, safe_extract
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
            safe_extract(tar_path, dest, repo_url=repo.url)
        except (ExtractError, OSError) as exc:
            _log(f"Could not copy the repository safely: {exc}")
            return 1
        _log(f"Copied the clean clone (taken before any code ran) to {dest}")
        if rep.verdict == rpt.WARN:
            _log("Note: the verdict was WARN. Read the report before running anything.")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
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
