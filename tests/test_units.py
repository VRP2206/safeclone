import io
import json
import tarfile

import pytest

from safeclone import netlog
from safeclone.quarantine import ExtractError, safe_extract
from safeclone.urls import RepoURLError, parse_repo_url


@pytest.mark.parametrize("raw,url,host,name", [
    ("https://github.com/a/b", "https://github.com/a/b", "github.com", "b"),
    ("https://github.com/a/b.git", "https://github.com/a/b.git", "github.com", "b"),
    ("https://GitHub.com/a/b/", "https://github.com/a/b", "github.com", "b"),
    ("git@github.com:a/b.git", "https://github.com/a/b.git", "github.com", "b"),
    ("https://gitlab.com/group/sub/proj", "https://gitlab.com/group/sub/proj", "gitlab.com", "proj"),
])
def test_good_urls(raw, url, host, name):
    r = parse_repo_url(raw)
    assert (r.url, r.host, r.name) == (url, host, name)


@pytest.mark.parametrize("raw", [
    "", "--upload-pack=touch /tmp/x", "file:///etc", "/home/me/repo", "ext::sh -c touch% /tmp/pwned",
    "http://github.com/a/b", "ssh://git@github.com/a/b", "https://user:pw@github.com/a/b",
    "https://github.com/a/b?x=1", "https://github.com:8443/a/b", "https://1.2.3.4/a/b",
    "https://github.com/a/../b", "https://github.com/", "https://github.com/a/b;rm -rf",
])
def test_bad_urls(raw):
    with pytest.raises(RepoURLError):
        parse_repo_url(raw)


def test_parse_packets():
    log = "\n".join(json.dumps(e) for e in [
        {"kind": "sniffer_start"},
        {"kind": "dns", "name": "evil.test", "qtype": "A"},
        {"kind": "dns", "name": "evil.test", "qtype": "AAAA"},
        {"kind": "conn", "proto": "tcp", "dst": "10.0.0.2", "port": 3128},  # the proxy
        {"kind": "conn", "proto": "tcp", "dst": "203.0.113.7", "port": 4444},
        {"kind": "conn", "proto": "tcp", "dst": "203.0.113.7", "port": 4444},
        {"kind": "conn", "proto": "udp", "dst": "127.0.0.1", "port": 9},
    ]) + "\nnot json\n"
    dns, direct = netlog.parse_packets(log, {"10.0.0.2"})
    assert dns == ["evil.test"]
    assert len(direct) == 1 and direct[0]["dst"] == "203.0.113.7" and direct[0]["count"] == 2


def _tar(tmp_path, entries):
    p = tmp_path / "t.tar"
    with tarfile.open(p, "w") as tf:
        for name, kind, extra in entries:
            ti = tarfile.TarInfo(name)
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "file":
                data = extra.encode()
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            elif kind == "sym":
                ti.type = tarfile.SYMTYPE
                ti.linkname = extra
                tf.addfile(ti)
            elif kind == "hard":
                ti.type = tarfile.LNKTYPE
                ti.linkname = extra
                tf.addfile(ti)
    return p


def test_extract_ok(tmp_path):
    p = _tar(tmp_path, [("repo", "dir", ""), ("repo/a.txt", "file", "hi"), ("repo/link", "sym", "a.txt"),
                        ("repo/.git/hooks/pre-commit", "file", "evil"), ("repo/.git/hooks/x.sample", "file", "ok")])
    safe_extract(p, tmp_path / "out")
    assert (tmp_path / "out/a.txt").read_text() == "hi"
    assert (tmp_path / "out/link").is_symlink()
    assert not (tmp_path / "out/.git/hooks/pre-commit").exists()
    assert (tmp_path / "out/.git/hooks/x.sample").exists()


@pytest.mark.parametrize("entries", [
    [("repo/../evil", "file", "x")],
    [("/etc/evil", "file", "x")],
    [("other/a", "file", "x")],
    [("repo/l", "sym", "/etc/passwd")],
    [("repo/l", "sym", "../../outside")],
    [("repo/h", "hard", "/etc/passwd")],
])
def test_extract_rejects(tmp_path, entries):
    p = _tar(tmp_path, [("repo", "dir", "")] + entries)
    with pytest.raises(ExtractError):
        safe_extract(p, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_extract_refuses_existing_dest(tmp_path):
    p = _tar(tmp_path, [("repo", "dir", "")])
    (tmp_path / "out").mkdir()
    with pytest.raises(ExtractError):
        safe_extract(p, tmp_path / "out")
