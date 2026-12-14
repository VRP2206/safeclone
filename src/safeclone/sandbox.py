"""The isolated environment the untrusted repository lives in.

Layout of one session (all names carry a random session id):

    internet
       |
    [proxy]  <- on the default bridge AND the internal network; logs + allowlist
       |
    ===== internal network (no route out) =====
       |
    [sandbox] <- the repo is cloned and run here; HTTP(S)_PROXY points at proxy
       |
    [sink]    <- default gateway for the sandbox; forwarding off, drops everything
    [tap]     <- shares the sandbox's network namespace; a packet logger records
                 DNS lookups and any connection that tries to skip the proxy

The sandbox has no host folders mounted, no credentials, all Linux
capabilities dropped, and CPU, memory and process limits.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import docker
from .docker import LABEL, DockerError

PROXY_ALIAS = "safeclone-proxy"
PROXY_PORT = 3128

DEFAULT_RUN_ALLOW = [
    # Python
    "pypi.org", "files.pythonhosted.org",
    # JavaScript
    "registry.npmjs.org", "registry.yarnpkg.com",
    # Rust
    "crates.io", "index.crates.io", "static.crates.io",
    # Go
    "proxy.golang.org", "sum.golang.org",
    # Ruby
    "rubygems.org", "index.rubygems.org",
]


@dataclass
class Limits:
    memory: str = "2g"
    cpus: str = "2"
    pids: int = 512
    clone_timeout: int = 600


@dataclass
class ExecResult:
    command: str
    exit_code: int | None
    output: str
    duration: float
    timed_out: bool = False


@dataclass
class Session:
    limits: Limits = field(default_factory=Limits)
    runtime: str | None = None  # e.g. "runsc" for gVisor, if installed
    # Network the proxy uses to reach the outside world. "bridge" is Docker's
    # default; tests point it at a private network with a local git server.
    proxy_network: str = field(default_factory=lambda: os.environ.get("SAFECLONE_PROXY_NETWORK", "bridge"))
    log: callable = print
    id: str = field(default_factory=lambda: secrets.token_hex(4))
    started: bool = False
    sinkhole_ok: bool = False

    # -- names -------------------------------------------------------------
    @property
    def net(self) -> str:
        return f"safeclone-{self.id}-net"

    @property
    def proxy(self) -> str:
        return f"safeclone-{self.id}-proxy"

    @property
    def box(self) -> str:
        return f"safeclone-{self.id}-sandbox"

    @property
    def sink(self) -> str:
        return f"safeclone-{self.id}-sink"

    @property
    def tap(self) -> str:
        return f"safeclone-{self.id}-tap"

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        monitor_img = docker.ensure_image("monitor", self.log)
        sandbox_img = docker.ensure_image("sandbox", self.log)
        label = f"{LABEL}={self.id}"
        self.started = True

        docker.run(["network", "create", "--internal", "--label", label, self.net])

        # Proxy: starts on the default bridge (internet), then joins the internal network.
        docker.run([
            "create", "--name", self.proxy, "--label", label, "--network", self.proxy_network,
            "--read-only", "--tmpfs", "/run/safeclone:uid=10001,gid=10001,mode=0700",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--memory", "256m", "--pids-limit", "128",
            "-e", "SAFECLONE_ALLOW=",
            monitor_img,
        ])
        docker.run(["network", "connect", "--alias", PROXY_ALIAS, self.net, self.proxy])
        docker.run(["start", self.proxy])
        self.set_policy("clone", [])

        proxy_url = f"http://{PROXY_ALIAS}:{PROXY_PORT}"
        env = {
            "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url,
            "http_proxy": proxy_url, "https_proxy": proxy_url,
            "npm_config_proxy": proxy_url, "npm_config_https_proxy": proxy_url,
            "NO_PROXY": "localhost,127.0.0.1", "no_proxy": "localhost,127.0.0.1",
            "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1",
        }
        args = [
            "run", "-d", "--name", self.box, "--label", label,
            "--network", self.net, "--hostname", "sandbox",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--memory", self.limits.memory, "--memory-swap", self.limits.memory,
            "--cpus", self.limits.cpus, "--pids-limit", str(self.limits.pids),
        ]
        if self.runtime:
            args += ["--runtime", self.runtime]
        for k, v in env.items():
            args += ["-e", f"{k}={v}"]
        docker.run(args + [sandbox_img])

        # Sinkhole default route, so direct connection attempts produce packets
        # the logger can see (see netsetup.py). The sinkhole lives only on the
        # internal network and has IP forwarding off: it drops what it gets.
        docker.run([
            "run", "-d", "--name", self.sink, "--label", label, "--network", self.net,
            "--sysctl", "net.ipv4.ip_forward=0", "--sysctl", "net.ipv4.conf.all.send_redirects=0",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
            "--memory", "32m", "--pids-limit", "8",
            monitor_img, "sleep", "infinity",
        ])
        sink_ip = docker.out(["inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{self.net}\").IPAddress}}}}",
                              self.sink])
        setup = docker.run([
            "run", "--rm", "--network", f"container:{self.box}",
            "--user", "root", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
            "--security-opt", "no-new-privileges", "--read-only",
            monitor_img, "python", "/opt/safeclone/netsetup.py", sink_ip,
        ], check=False)
        self.sinkhole_ok = setup.returncode == 0
        if not self.sinkhole_ok:
            self.log("Warning: could not add the sinkhole route; direct connection attempts may go unseen. "
                     + setup.stderr.decode(errors="replace").strip()[-200:])

        # Packet logger inside the sandbox's network namespace. It needs a raw
        # socket (NET_RAW), which the sandbox itself does not get.
        docker.run([
            "run", "-d", "--name", self.tap, "--label", label,
            "--network", f"container:{self.box}",
            "--user", "root", "--cap-drop", "ALL", "--cap-add", "NET_RAW",
            "--security-opt", "no-new-privileges", "--read-only", "--memory", "128m",
            monitor_img, "python", "-u", "/opt/safeclone/sniffer.py",
        ])
        self._wait_for_tap()

    def _wait_for_tap(self, timeout: float = 15) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            logs = docker.run(["logs", self.tap], check=False)
            text = (logs.stdout + logs.stderr).decode(errors="replace")
            if "sniffer_start" in text:
                return
            time.sleep(0.3)
        raise DockerError("packet logger did not start in time")

    def set_policy(self, phase: str, allow: list[str]) -> None:
        """Switch the proxy's allowlist, e.g. between the clone and run phases."""
        body = "\n".join([f"phase={phase}", *allow]) + "\n"
        docker.run(["exec", "-i", self.proxy, "sh", "-c", "cat > /run/safeclone/allow"], input=body.encode())

    def teardown(self) -> None:
        if not self.started:
            return
        ids = docker.out(["ps", "-aq", "--filter", f"label={LABEL}={self.id}"], check=False)
        if ids:
            docker.run(["rm", "-f", *ids.split()], check=False)
        docker.run(["network", "rm", self.net], check=False)

    # -- actions -----------------------------------------------------------
    def clone(self, url: str, host: str) -> ExecResult:
        self.set_policy("clone", [host])
        res = self.exec(
            f"git clone --no-recurse-submodules -- {_sh_quote(url)} /work/repo",
            workdir="/work", timeout=self.limits.clone_timeout,
        )
        return res

    def snapshot(self, dest_tar: Path) -> None:
        """Copy the repository out as a tar stream, before anything runs."""
        dest_tar.parent.mkdir(parents=True, exist_ok=True)
        with open(dest_tar, "wb") as fh:
            proc = subprocess.run([docker.docker_bin(), "cp", f"{self.box}:/work/repo", "-"],
                                  stdout=fh, stderr=subprocess.PIPE, timeout=600)
        if proc.returncode != 0:
            raise DockerError(f"could not copy the clone out of the sandbox: {proc.stderr.decode(errors='replace')}")

    def exec(self, command: str, *, workdir: str = "/work/repo", timeout: int = 900) -> ExecResult:
        t0 = time.time()
        # `timeout` runs inside the container so the whole process group is killed there;
        # the outer timeout is only a backstop if the docker CLI itself hangs.
        inner = ["timeout", "--kill-after=5", str(timeout), "bash", "-lc", command]
        try:
            proc = docker.run(["exec", "-w", workdir, self.box, *inner], check=False, timeout=timeout + 30)
        except DockerError:
            return ExecResult(command, None, "", time.time() - t0, timed_out=True)
        output = (proc.stdout + proc.stderr).decode(errors="replace")
        timed_out = proc.returncode in (124, 137) and time.time() - t0 >= timeout
        return ExecResult(command, proc.returncode, output, time.time() - t0, timed_out=timed_out)

    # -- evidence ----------------------------------------------------------
    def proxy_ips(self) -> set[str]:
        fmt = "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"
        return set(docker.out(["inspect", "-f", fmt, self.proxy]).split())

    def proxy_log(self) -> str:
        return docker.run(["logs", self.proxy], check=False).stdout.decode(errors="replace")

    def tap_log(self) -> str:
        return docker.run(["logs", self.tap], check=False).stdout.decode(errors="replace")

    def file_changes(self) -> list[tuple[str, str]]:
        """(kind, path) for every file the sandbox added (A), changed (C) or deleted (D)."""
        rows = docker.out(["diff", self.box], check=False).splitlines()
        result = []
        for row in rows:
            kind, _, path = row.partition(" ")
            if path.startswith(("/work/repo/", "/proc", "/sys", "/dev")) or path == "/work/repo":
                continue
            result.append((kind, path))
        return result

    def processes(self) -> str:
        return docker.out(["top", self.box, "-eo", "pid,ppid,user,etime,args"], check=False)


def _sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def cleanup_stale() -> int:
    """Remove containers and networks left behind by crashed sessions."""
    ids = docker.out(["ps", "-aq", "--filter", f"label={LABEL}"], check=False).split()
    if ids:
        docker.run(["rm", "-f", *ids], check=False)
    nets = docker.out(["network", "ls", "-q", "--filter", f"label={LABEL}"], check=False).split()
    if nets:
        docker.run(["network", "rm", *nets], check=False)
    return len(ids)
