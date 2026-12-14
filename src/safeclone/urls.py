"""Validation and normalisation of repository URLs.

Only plain HTTPS remotes are accepted. Other git transports (file://, ext::,
local paths, ssh) either reach the host machine or need credentials, which
the sandbox must never have.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_SCP_LIKE = re.compile(r"^git@(?P<host>[A-Za-z0-9.-]+):(?P<path>[A-Za-z0-9._/-]+)$")
_HOST_OK = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_PATH_OK = re.compile(r"^/[A-Za-z0-9._~/-]+$")


class RepoURLError(ValueError):
    pass


@dataclass(frozen=True)
class RepoURL:
    url: str   # normalised https URL passed to git
    host: str  # lower-case host name
    name: str  # default directory name, like `git clone` would pick


def parse_repo_url(raw: str) -> RepoURL:
    raw = raw.strip()
    if not raw or raw.startswith("-"):
        raise RepoURLError("repository URL is empty or looks like an option")

    m = _SCP_LIKE.match(raw)
    if m:  # git@github.com:owner/repo.git -> https://github.com/owner/repo.git
        raw = f"https://{m.group('host')}/{m.group('path')}"

    parts = urlsplit(raw)
    if parts.scheme.lower() != "https":
        raise RepoURLError("only https:// repository URLs are supported (or git@host:owner/repo)")
    if parts.username or parts.password:
        raise RepoURLError("URLs with embedded credentials are not allowed")
    if parts.query or parts.fragment:
        raise RepoURLError("URLs with a query string or fragment are not allowed")
    try:
        port = parts.port
    except ValueError as exc:
        raise RepoURLError("invalid port in URL") from exc
    if port not in (None, 443):
        raise RepoURLError("custom ports are not supported")

    host = (parts.hostname or "").lower()
    if not _HOST_OK.match(host) or re.fullmatch(r"[\d.]+", host):
        raise RepoURLError(f"invalid or numeric host name: {host!r}")
    if host in ("localhost",) or host.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa")) \
            or "." not in host:
        raise RepoURLError(f"refusing local or internal host name: {host!r}")
    path = parts.path.rstrip("/")
    if not _PATH_OK.match(path) or "/../" in path + "/" or "/./" in path + "/":
        raise RepoURLError("invalid repository path")

    name = path.rsplit("/", 1)[-1]
    if name.endswith(".git"):
        name = name[:-4]
    if not name or name in (".", ".."):
        raise RepoURLError("could not work out a directory name from the URL")

    return RepoURL(url=f"https://{host}{path}", host=host, name=name)
