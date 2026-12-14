"""Thin wrapper around the docker CLI.

Using the CLI (instead of the Docker SDK) keeps the package dependency-free
and works the same with Docker Desktop on Windows and macOS, and with
Podman's docker-compatible CLI.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from importlib import resources
from pathlib import Path

LABEL = "safeclone.session"


class DockerError(RuntimeError):
    pass


def docker_bin() -> str:
    exe = shutil.which("docker") or shutil.which("podman")
    if not exe:
        raise DockerError("Docker was not found. Install Docker Desktop: https://www.docker.com/products/docker-desktop/")
    return exe


def run(args: list[str], *, check: bool = True, timeout: float | None = 120,
        input: bytes | None = None, capture: bool = True) -> subprocess.CompletedProcess:
    cmd = [docker_bin(), *args]
    try:
        proc = subprocess.run(cmd, input=input, capture_output=capture, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise DockerError(f"docker {args[0]} timed out after {timeout}s") from exc
    if check and proc.returncode != 0:
        err = (proc.stderr or b"").decode(errors="replace").strip()
        raise DockerError(f"docker {' '.join(args[:2])} failed: {err}")
    return proc


def out(args: list[str], **kw) -> str:
    return run(args, **kw).stdout.decode(errors="replace").strip()


def check_daemon() -> str:
    """Return the server version, or raise DockerError with a helpful message."""
    try:
        return out(["info", "--format", "{{.ServerVersion}}"], timeout=30)
    except DockerError as exc:
        raise DockerError("Docker is installed but not running. Start Docker Desktop and try again.") from exc


def _image_dir(kind: str) -> Path:
    return Path(str(resources.files("safeclone") / "images" / kind))


def image_tag(kind: str) -> str:
    """Content-addressed tag, so changed Dockerfiles rebuild automatically."""
    h = hashlib.sha256()
    d = _image_dir(kind)
    for f in sorted(p for p in d.rglob("*") if p.is_file()):
        h.update(f.relative_to(d).as_posix().encode())
        h.update(f.read_bytes())
    return f"safeclone-{kind}:{h.hexdigest()[:12]}"


def ensure_image(kind: str, log=print) -> str:
    tag = image_tag(kind)
    if run(["image", "inspect", tag], check=False).returncode == 0:
        return tag
    log(f"Building {kind} image (first run only, this can take a few minutes)...")
    run(["build", "-t", tag, str(_image_dir(kind))], timeout=1800)
    return tag
