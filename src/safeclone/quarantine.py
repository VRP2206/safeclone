"""Hold the pristine clone outside the sandbox and release it safely.

Right after `git clone` finishes, and before any repository code runs, the
clone is copied out of the sandbox as a tar archive. Only that untouched copy
is ever extracted onto the user's disk, so anything the code does while it
runs cannot leak into the files the user receives.

Extraction is defensive because the archive content is attacker-controlled
and the host disk may behave differently from the Linux sandbox:
- macOS and Windows disks are usually case-insensitive and normalise Unicode,
  so `A` and `a` (or two spellings of `é`) are the same entry there. Any such
  collision is rejected, as is any entry that sits under a symlink.
- Symlinks must stay inside the repository and may not point into `.git`.
- Names Windows treats specially (`CON`, `a:b`, trailing dots) are rejected.
- `.git/config` is rewritten from scratch and active hooks are removed, so
  nothing in `.git` can run a command later (core.fsmonitor, core.pager, ...).
"""

from __future__ import annotations

import os
import posixpath
import re
import shutil
import sys
import tarfile
import unicodedata
from pathlib import Path

MAX_ENTRIES = 500_000
_WIN_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$", re.IGNORECASE)
_WIN_BAD_CHARS = set('<>:"|?*\\') | {chr(c) for c in range(32)} | {"\x7f"}
_BRANCH_OK = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")


class ExtractError(RuntimeError):
    pass


def _fold(path: str) -> str:
    return unicodedata.normalize("NFC", path).casefold()


def _check_component(name: str, full: str) -> None:
    if name in ("", ".", ".."):
        raise ExtractError(f"unsafe path in archive: {full!r}")
    if any(ch in _WIN_BAD_CHARS for ch in name):
        raise ExtractError(f"file name not allowed on Windows/macOS: {full!r}")
    if name.endswith((".", " ")) or _WIN_RESERVED.match(name):
        raise ExtractError(f"reserved or ambiguous Windows file name: {full!r}")


def _plan(tf: tarfile.TarFile, top: str) -> list[tarfile.TarInfo]:
    """Validate every member and return them renamed relative to the repo root."""
    members = tf.getmembers()
    if len(members) > MAX_ENTRIES:
        raise ExtractError("archive has too many entries")
    seen: dict[str, str] = {}
    symlinks: set[str] = set()
    planned: list[tarfile.TarInfo] = []

    for m in members:
        name = m.name
        if name.startswith("/") or "\\" in name:
            raise ExtractError(f"unsafe path in archive: {name!r}")
        parts = name.split("/")
        parts = [p for p in parts if p != ""]
        if not parts or parts[0] != top:
            raise ExtractError(f"unexpected entry outside repository: {name!r}")
        rel_parts = parts[1:]
        if not rel_parts:
            continue  # the top directory itself
        for p in rel_parts:
            _check_component(p, name)
        rel = "/".join(rel_parts)

        if m.isdev() or m.isfifo():
            raise ExtractError(f"device or fifo in archive: {name!r}")
        if m.islnk():
            raise ExtractError(f"hard link in archive: {name!r}")
        if not (m.isfile() or m.isdir() or m.issym()):
            raise ExtractError(f"unsupported entry type in archive: {name!r}")

        folded = _fold(rel)
        if folded in seen and not (m.isdir() and seen[folded] == rel):
            raise ExtractError(f"paths collide on case-insensitive disks: {seen[folded]!r} and {rel!r}")
        seen[folded] = rel

        if m.issym():
            target = m.linkname
            if not target or target.startswith("/") or "\\" in target or ":" in target:
                raise ExtractError(f"symlink with absolute or odd target: {rel!r} -> {target!r}")
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
            if resolved == ".." or resolved.startswith("../"):
                raise ExtractError(f"symlink pointing outside the repository: {rel!r} -> {target!r}")
            if resolved == "." or _fold(resolved).split("/")[0] == ".git" or folded.split("/")[0] == ".git":
                raise ExtractError(f"symlink into .git or the repository root: {rel!r} -> {target!r}")
            symlinks.add(folded)

        mode = (m.mode & 0o755) | (0o700 if m.isdir() else 0o600)
        planned.append(m.replace(name=rel, mode=mode, uid=0, gid=0, uname="", gname="", deep=False))

    # Second pass, once every symlink is known: nothing may live under a
    # symlink, because on a case-insensitive disk `a/x` can otherwise be
    # written *through* a link called `A`.
    for m in planned:
        p = m.name.split("/")
        for i in range(1, len(p)):
            if _fold("/".join(p[:i])) in symlinks:
                raise ExtractError(f"entry below a symlink: {m.name!r}")
    return planned


def safe_extract(tar_path: Path, dest: Path, top: str = "repo", repo_url: str | None = None) -> list[str]:
    """Extract `top/` from tar_path into dest (which must not exist yet).

    Returns the symlinks that could not be created (Windows without Developer
    Mode cannot create symlinks; tarfile then copies the target file or skips it).
    """
    if not hasattr(tarfile, "data_filter"):
        raise ExtractError("this Python is too old for safe extraction; use 3.10.12+, 3.11.4+ or 3.12+")
    dest = Path(dest)
    if dest.exists():
        raise ExtractError(f"destination already exists: {dest}")
    staging = dest.with_name(dest.name + ".safeclone-partial")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    try:
        with tarfile.open(tar_path) as tf:
            members = _plan(tf, top)
            tf.extractall(staging, members=members, filter="data")
        # tarfile falls back to copying the target (or skipping) when the OS
        # refuses symlinks, so check for a real link, not just a path.
        missing = [m.name for m in members if m.issym() and not (staging / m.name).is_symlink()]
        _neutralise_git_dir(staging / ".git", repo_url)
        staging.rename(dest)
        return missing
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _neutralise_git_dir(git_dir: Path, repo_url: str | None) -> None:
    """Drop active hooks and replace .git/config with a minimal, known-safe one."""
    if not git_dir.is_dir() or git_dir.is_symlink():
        return
    hooks = git_dir / "hooks"
    if hooks.is_dir():
        for f in hooks.iterdir():
            if not f.name.endswith(".sample") or f.is_symlink():
                if f.is_dir() and not f.is_symlink():
                    shutil.rmtree(f)
                else:
                    f.unlink()

    branch = None
    head = git_dir / "HEAD"
    if head.is_file():
        text = head.read_text(errors="replace").strip()
        if text.startswith("ref: refs/heads/"):
            cand = text[len("ref: refs/heads/"):]
            if _BRANCH_OK.match(cand) and ".." not in cand:
                branch = cand

    lines = ["[core]", "\trepositoryformatversion = 0", "\tbare = false", "\tlogallrefupdates = true"]
    if sys.platform == "win32":
        lines += ["\tfilemode = false", "\tsymlinks = false", "\tignorecase = true"]
    elif sys.platform == "darwin":
        lines += ["\tfilemode = true", "\tignorecase = true", "\tprecomposeunicode = true"]
    else:
        lines += ["\tfilemode = true"]
    if repo_url and not any(c in repo_url for c in '"\\\n\r'):
        lines += ['[remote "origin"]', f"\turl = {repo_url}", "\tfetch = +refs/heads/*:refs/remotes/origin/*"]
        if branch:
            lines += [f'[branch "{branch}"]', "\tremote = origin", f"\tmerge = refs/heads/{branch}"]
    cfg = git_dir / "config"
    if cfg.is_symlink():
        cfg.unlink()
    cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(cfg, 0o644)


def symlink_warning(missing: list[str]) -> str:
    """Explain symlinks that the OS refused to create (Windows without Developer Mode)."""
    from .report import clean
    shown = ", ".join(clean(m) for m in missing[:5])
    more = f" and {len(missing) - 5} more" if len(missing) > 5 else ""
    return (f"Warning: {len(missing)} symlink(s) could not be created on this machine ({shown}{more}). "
            "On Windows, turn on Developer Mode (or run git config core.symlinks true) and copy again "
            "if the project needs them.")
