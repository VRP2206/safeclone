"""Hold the pristine clone outside the sandbox and release it safely.

Right after `git clone` finishes, and before any repository code runs, the
clone is copied out of the sandbox as a tar archive. Only that untouched copy
is ever extracted onto the user's disk, so anything the code does while it
runs cannot leak into the files the user receives.
"""

from __future__ import annotations

import os
import shutil
import tarfile
from pathlib import Path


class ExtractError(RuntimeError):
    pass


def _check_member(member: tarfile.TarInfo, top: str) -> str | None:
    """Return the path relative to the repo root, or raise on anything unsafe."""
    name = member.name
    if name.startswith("/") or "\\" in name or ".." in Path(name).parts:
        raise ExtractError(f"unsafe path in archive: {name!r}")
    parts = Path(name).parts
    if not parts or parts[0] != top:
        raise ExtractError(f"unexpected entry outside repository: {name!r}")
    if member.isdev() or member.isfifo():
        raise ExtractError(f"device or fifo in archive: {name!r}")
    if member.islnk():
        raise ExtractError(f"hard link in archive: {name!r}")
    if member.issym():
        target = member.linkname
        if target.startswith("/") or "\\" in target:
            raise ExtractError(f"symlink with absolute target: {name!r} -> {target!r}")
        resolved = os.path.normpath(os.path.join(os.path.dirname(name), target))
        if resolved == ".." or resolved.startswith(".." + os.sep) or Path(resolved).parts[0] != top:
            raise ExtractError(f"symlink pointing outside the repository: {name!r} -> {target!r}")
    rel = Path(*parts[1:]) if len(parts) > 1 else None
    return rel.as_posix() if rel else None


def safe_extract(tar_path: Path, dest: Path, top: str = "repo") -> None:
    """Extract `top/` from tar_path into dest (which must not exist yet)."""
    dest = Path(dest)
    if dest.exists():
        raise ExtractError(f"destination already exists: {dest}")
    staging = dest.with_name(dest.name + ".safeclone-partial")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    try:
        with tarfile.open(tar_path) as tf:
            members = []
            for m in tf.getmembers():
                rel = _check_member(m, top)
                if rel is None:
                    continue
                m = m.replace(name=rel, mode=(m.mode & 0o755) | (0o700 if m.isdir() else 0o600))
                members.append(m)
            kwargs = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
            tf.extractall(staging, members=members, **kwargs)  # noqa: S202 - members validated above
        _neutralise_git_dir(staging / ".git")
        staging.rename(dest)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _neutralise_git_dir(git_dir: Path) -> None:
    """Belt and braces: drop any active hooks from the copied .git directory."""
    hooks = git_dir / "hooks"
    if hooks.is_dir():
        for f in hooks.iterdir():
            if not f.name.endswith(".sample"):
                if f.is_dir():
                    shutil.rmtree(f)
                else:
                    f.unlink()
