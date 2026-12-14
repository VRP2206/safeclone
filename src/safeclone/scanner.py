"""Static scan of the cloned repository, before any of its code runs.

The scan reads the pristine snapshot tar directly (nothing is extracted or
executed) and looks for:

- things that run automatically: install scripts, native builds, editor tasks
  that run when a folder is opened, direnv/mise files, git filter drivers,
  package-manager hooks, Python startup files, submodules
- known-bad code patterns: reverse shells, encoded payloads that are executed,
  credential and wallet theft, crypto miners, exfiltration webhooks,
  persistence (cron, launch agents, Windows Run keys, scheduled tasks)
- obfuscation: very long lines, packed JavaScript, hidden Unicode controls
- dependency trickery: custom package indexes, dependencies from URLs, and
  packages known to be malicious (OSV database, optional network lookup)

Every finding carries `path:line`. The scan is a filter, not a proof: a clean
scan never turns into a PASS on its own (see report.verdict).

Robustness rules (from review): every regular file outside .git is scanned
unless it is clearly binary, whatever its name; oversized files are scanned
at both ends; any budget or time limit that stops the scan early, and any
internal error, is reported as a FAIL "scan incomplete" finding, so an
attacker cannot buy silence with junk files.
"""

from __future__ import annotations

import bisect
import codecs
import json
import re
import tarfile
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .report import FAIL, INFO, WARN, Finding, _ORDER

MAX_FILE = 2 * 1024 * 1024          # bytes scanned from the head (and tail) of one file
MAX_TOTAL = 400 * 1024 * 1024       # bytes read in total before the scan is declared incomplete
DEADLINE = 600.0                    # seconds (override with --scan-timeout)
MAX_PER_RULE_FILE = 5               # findings per (rule, file)
MAX_FINDINGS = 1000                 # findings overall
MAX_DEPS_PER_FILE = 2000
MAX_HOSTS = 500
LONG_LINE = 5000

DOC_EXT = {".md", ".markdown", ".rst", ".txt", ".adoc", ".csv", ".tsv", ".log"}
DATA_EXT = {".json", ".lock", ".svg", ".xml", ".map", ".csv", ".tsv"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff", ".woff", ".woff2",
              ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".mov", ".avi", ".pdf", ".zip",
              ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".class", ".pyc", ".o", ".a", ".so", ".dylib",
              ".dll", ".exe", ".bin", ".wasm", ".npy", ".pt", ".onnx", ".pkl", ".parquet", ".sqlite", ".db",
              ".ai", ".psd", ".fig", ".sketch", ".xcf", ".whl", ".egg", ".nupkg", ".apk", ".ipa", ".dmg", ".iso",
              ".msi", ".deb", ".rpm", ".icns", ".heic", ".avif", ".flac", ".m4a", ".aac", ".mkv", ".docx", ".xlsx",
              ".pptx", ".odt", ".blend", ".glb", ".fbx", ".h5", ".ckpt", ".safetensors"}
# Binary formats that carry code: pickles run code when loaded, packages and
# archives install or run it.
RISKY_BLOB_EXT = {
    ".pkl": (WARN, "pickle file (runs code when loaded)"),
    ".pickle": (WARN, "pickle file (runs code when loaded)"),
    ".joblib": (WARN, "joblib/pickle file (runs code when loaded)"),
    ".pt": (INFO, "PyTorch file (may contain a pickle)"),
    ".ckpt": (INFO, "model checkpoint (may contain a pickle)"),
    ".whl": (INFO, "Python wheel"),
    ".egg": (INFO, "Python egg"),
    ".jar": (INFO, "Java archive"),
    ".nupkg": (INFO, "NuGet package"),
}
BINARY_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"PK\x03\x04", b"%PDF", b"\x1f\x8b", b"wOFF", b"wOF2",
                b"\x00asm", b"BZh", b"\xfd7zXZ", b"7z\xbc\xaf", b"Rar!", b"RIFF", b"ID3", b"OggS", b"\x00\x00\x01\x00")
SCRIPT_EXT = {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat",
              ".cmd", ".vbs", ".rb", ".pl", ".php", ".lua", ".command", ".pth", ""}
TEST_DIR = re.compile(r"(^|/)(tests?|__tests__|fixtures?|examples?|testdata|spec)/", re.I)
SUSPICIOUS_LONG = re.compile(r"(?<![.\w])(eval|Function|atob|exec)\s*\(|fromCharCode|(\\x[0-9a-f]{2}){20}", re.I)
MINIFIED = re.compile(r"(^|/)(dist|vendor|node_modules|third_party)/|\.min\.(js|css)$|[.-]bundle\.js$|\.map$|"
                      r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock)$|\.ipynb$",
                      re.I)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    pattern: re.Pattern


def _r(id, sev, title, pat, flags=re.I):
    return Rule(id, sev, title, re.compile(pat, flags))


# FAIL is reserved for patterns that ordinary projects do not contain, because
# a FAIL blocks the copy. Broader patterns are WARN.
CODE_RULES = [
    # Reverse shells and remote command channels
    _r("revshell-devtcp", FAIL, "Reverse shell (shell wired to /dev/tcp)",
       r"(\b(ba|z)?sh\s+-i\b[^\n]{0,80}/dev/(tcp|udp)/|/dev/(tcp|udp)/[^\s]+/\d+[^\n]{0,40}0>&1|"
       r"exec\s+\d+<>\s*/dev/(tcp|udp)/)"),
    _r("devtcp", WARN, "Raw network connection via /dev/tcp", r"/dev/(tcp|udp)/[\w.$\{\}-]+/\d+"),
    _r("revshell-nc", FAIL, "Reverse shell pattern (netcat -e)", r"\b(nc|ncat|netcat)\b[^\n]{0,40}\s-(e|c)\s+/?\S*(sh|cmd)"),
    _r("revshell-py", FAIL, "Python reverse shell pattern",
       r"socket\.socket\([^\n]{0,200}(dup2|subprocess\.call\(\[?['\"]/bin/(ba)?sh)"),
    # Download and run
    _r("curl-pipe-sh", WARN, "Downloads a script and runs it", r"\b(curl|wget)\b[^\n|]{0,300}\|\s*(sudo\s+)?(ba|z)?sh\b"),
    _r("iex-download", FAIL, "PowerShell downloads and runs code",
       r"(iex|invoke-expression)\s*\(?\s*\(?\s*(new-object\s+net\.webclient|iwr|invoke-webrequest|irm)"),
    _r("ps-encoded", FAIL, "PowerShell encoded command",
       r"powershell(\.exe)?[^\n]{0,80}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"),
    _r("lolbins", WARN, "Windows living-off-the-land binary",
       r"\b(certutil(\.exe)?\s+-(decode|urlcache)|mshta(\.exe)?\s+(http|vbscript|javascript)|regsvr32[^\n]{0,40}/i:http|"
       r"rundll32(\.exe)?[^\n]{0,60}javascript:|bitsadmin[^\n]{0,40}/transfer)"),
    # Encoded payloads that get executed
    _r("exec-b64-py", FAIL, "Executes decoded/decompressed data (Python)",
       r"(?<![.\w])(exec|eval)\s*\(\s*[^\n]{0,80}(b64decode|b32decode|a85decode|decompress|unhexlify|marshal\.loads|"
       r"codecs\.decode)", flags=0),
    _r("exec-b64-js", FAIL, "Executes decoded data (JavaScript)",
       r"(?<![.\w])(eval|Function|execSync|exec)\s*\(\s*[^\n]{0,80}(atob\s*\(|Buffer\.from\([^\n]{0,200}"
       r"['\"](base64|hex)['\"])", flags=0),
    _r("b64-to-shell", FAIL, "Decoded data piped into a shell", r"base64\s+(-d|--decode|-D)[^\n]{0,40}\|\s*(ba|z)?sh\b"),
    _r("marshal-loads", WARN, "Loads marshalled Python bytecode", r"\bmarshal\.loads\s*\("),
    _r("dynamic-import-b64", WARN, "Builds an import name at runtime", r"__import__\s*\(\s*['\"](base64|zlib|marshal)['\"]"),
    # Credential and wallet theft
    _r("cred-ssh", WARN, "Reads SSH private keys", r"\.ssh/(id_rsa|id_ed25519|id_ecdsa|id_dsa)\b"),
    _r("cred-cloud", WARN, "Reads cloud credentials", r"\.aws/credentials|\.config/gcloud/|\.azure/|\.kube/config|\.docker/config\.json"),
    _r("cred-browser-steal", FAIL, "Copies or uploads browser password/cookie databases",
       r"(Login Data|Network[\\/]+Cookies|key4\.db|logins\.json)[^\n]{0,120}(copy|shutil|sqlite3|readFile|upload|post|send)|"
       r"(copy|shutil|sqlite3|readFile|upload|post|send)[^\n]{0,120}(Login Data|Network[\\/]+Cookies|key4\.db|logins\.json)",
       flags=0),
    _r("cred-browser", WARN, "Touches browser profile or password stores",
       r"[\\/](Login Data|Local State|Web Data|Network[\\/]+Cookies)\b|\bkey4\.db\b|\blogins\.json\b", flags=0),
    _r("cred-keychain", FAIL, "Dumps the macOS keychain",
       r"security\s+(find-generic-password|find-internet-password|dump-keychain)\b[^\n]{0,60}-[wg]"),
    _r("cred-wallet", WARN, "Refers to crypto wallet files",
       r"wallet\.dat|\bExodus[\\/]+exodus\.wallet|\.config/solana/id\.json|Electrum[\\/]+wallets|"
       r"nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa"),  # MetaMask, Phantom extension ids
    _r("cred-discord", FAIL, "Reads Discord tokens", r"discord[^\n]{0,40}Local Storage[\\/]+leveldb"),
    _r("cred-env-dump", WARN, "Collects all environment variables and sends them",
       r"(os\.environ|process\.env)\b[^\n]{0,120}(requests\.post|fetch\(|axios\.post|urlopen|http\.request)|"
       r"(requests\.post|fetch\(|axios\.post|urlopen|http\.request)[^\n]{0,120}(dict\(os\.environ\)|os\.environ\b(?!\.get|\[)|"
       r"JSON\.stringify\(process\.env\))"),
    # Exfiltration channels
    _r("exfil-webhook", WARN, "Hard-coded chat webhook (common exfiltration channel)",
       r"discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot|hooks\.slack\.com/services/"),
    _r("exfil-paste", WARN, "Uses a paste or file-drop site", r"\b(pastebin\.com/raw|transfer\.sh|file\.io|0x0\.st|anonfiles)"),
    _r("tunnel", WARN, "Exposes the machine through a tunnel service", r"\b(ngrok|serveo\.net|localhost\.run|trycloudflare\.com)\b"),
    # Persistence
    _r("persist-cron", WARN, "Installs a cron job", r"crontab\s+(-l|-)\b|/etc/cron\.|/var/spool/cron"),
    _r("persist-launchd", WARN, "Installs a macOS launch agent", r"LaunchAgents|LaunchDaemons|launchctl\s+(load|bootstrap)"),
    _r("persist-win", WARN, "Installs a Windows autorun or scheduled task",
       r"CurrentVersion\\\\?Run\b|schtasks(\.exe)?\s+/create|Startup[\\/]+[^\n]{0,40}\.(lnk|bat|vbs|exe)"),
    _r("persist-shellrc", WARN, "Modifies shell startup files",
       r"(\b(echo|printf|cat)\b[^\n]{0,200}(?<!>)>>|\btee\s+-a)\s*['\"]?(~|\$HOME|/home/\w+|/root)?/?[^\s'\"]*\.(bashrc|zshrc|profile|bash_profile)\b"),
    # Miners
    _r("miner-run", FAIL, "Starts a crypto miner", r"stratum\+(tcp|ssl)://[^\s'\"]+[^\n]{0,80}\s(-u|--user|-p|--pass)\b|"
       r"\bxmrig\b[^\n]{0,80}\s(-o|--url)\s"),
    _r("miner", WARN, "Crypto mining reference", r"stratum\+(tcp|ssl)://|\bxmrig\b|\bminerd\b"),
    # Anti-analysis
    _r("anti-sandbox", WARN, "Checks whether it runs in a VM or sandbox",
       r"VBoxService|vmtoolsd|\bQEMU\b[^\n]{0,30}(check|detect)|IsDebuggerPresent"),
    _r("disable-defender", FAIL, "Tries to disable antivirus",
       r"Set-MpPreference[^\n]{0,60}-Disable|Add-MpPreference[^\n]{0,30}-ExclusionPath"),
]

BIDI = re.compile("[‪-‮⁦-⁩]")
ZERO_WIDTH = re.compile("[​-‍⁠]")
JS_OBF = re.compile(r"_0x[0-9a-f]{4,6}")
LONG_B64 = re.compile(r"['\"]([A-Za-z0-9+/]{400,}={0,2})['\"]")
URL = re.compile(r"\bhttps?://([A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,24})(?::\d+)?")
IPV4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")

EXEC_MAGIC = {b"\x7fELF": "Linux executable", b"\xcf\xfa\xed\xfe": "macOS executable",
              b"\xca\xfe\xba\xbe": "macOS universal binary", b"\xfe\xed\xfa\xcf": "macOS executable"}
WIN_EXE_EXT = {".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".ocx", ".bin", ""}

NPM_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare",
                 "dependencies")
COMPOSER_HOOKS = ("pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd",
                  "post-autoload-dump", "post-root-package-install", "post-create-project-cmd")


class ScanIncomplete(Exception):
    pass


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    partial_files: int = 0
    hosts: dict[str, str] = field(default_factory=dict)   # host -> first location
    ips: dict[str, str] = field(default_factory=dict)     # public IP -> first location
    dependencies: list[tuple[str, str, str]] = field(default_factory=list)  # (ecosystem, name, location)
    _per_key: dict = field(default_factory=dict)
    _dropped_worst: str | None = None
    _dropped_count: int = 0

    def add(self, sev, title, detail, location, key=None):
        """Add a finding, capped per (rule, file) and overall without losing severity."""
        if key is not None:
            n = self._per_key.get(key, 0)
            self._per_key[key] = n + 1
            if n >= MAX_PER_RULE_FILE:
                self._drop(sev)
                return
        if len(self.findings) >= MAX_FINDINGS:
            self._drop(sev)
            return
        self.findings.append(Finding(sev, title, detail, location))

    def _drop(self, sev):
        self._dropped_count += 1
        if self._dropped_worst is None or _ORDER[sev] > _ORDER[self._dropped_worst]:
            self._dropped_worst = sev

    def finish(self):
        if self._dropped_count:
            # The note keeps the worst severity among the findings it stands for.
            self.findings.append(Finding(self._dropped_worst, f"{self._dropped_count} more matches not listed",
                                         "Repeated matches are listed at most 5 times per rule and file."))
            self._dropped_count = 0


class _Lines:
    """Line lookup by character offset, built once per file."""

    def __init__(self, text: str):
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self.starts, max(offset, 0))


def _ext(path: str) -> str:
    return PurePosixPath(path).suffix.lower()


def _snippet(line: str, start: int = 0) -> str:
    a = max(0, start - 40)
    return line[a:a + 160].strip()


def _public_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not ip.startswith(("0.", "255."))


def _decode(data: bytes) -> tuple[str | None, bool]:
    """Return (text, had_nul). None means the data is clearly binary."""
    for bom, enc in ((codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF32_BE, "utf-32-be"),
                     (codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be")):
        if data.startswith(bom):
            return data[len(bom):].decode(enc, errors="replace"), False
    sample = data[:8192]
    # UTF-16 without BOM: every other byte is NUL in mostly-ASCII text
    if len(sample) >= 64 and sample[1::2].count(0) > len(sample) // 2 * 0.9:
        return data.decode("utf-16-le", errors="replace"), False
    if len(sample) >= 64 and sample[0::2].count(0) > len(sample) // 2 * 0.9:
        return data.decode("utf-16-be", errors="replace"), False
    had_nul = b"\x00" in data
    if sample:
        printable = len(data) - len(data.translate(None, bytes(range(32, 127)) + b"\t\n\r" + bytes(range(128, 256))))
        if printable / len(data) < 0.85:
            return None, had_nul
    return data.replace(b"\x00", b" ").decode("utf-8", errors="replace"), had_nul


def scan_tar(tar_path: Path, top: str = "repo", osv: bool = True, deadline: float = DEADLINE) -> ScanResult:
    res = ScanResult()
    t_end = time.monotonic() + deadline
    try:
        with tarfile.open(tar_path) as tf:
            for m in tf:
                if time.monotonic() > t_end:
                    raise ScanIncomplete(f"the scan hit its {int(deadline)} s time limit")
                parts = m.name.split("/")
                if not parts or parts[0] != top or len(parts) < 2 or not m.isfile():
                    continue
                rel = "/".join(parts[1:])
                if rel == ".git" or rel.startswith(".git/"):
                    continue
                if res.bytes_scanned > MAX_TOTAL:
                    raise ScanIncomplete(f"the repository has more than {MAX_TOTAL // 2**20} MB of files")
                try:
                    _scan_member(res, tf, m, rel, t_end)
                except ScanIncomplete:
                    raise
                except Exception as exc:  # a crafted file must not stop the scan or the report
                    res.add(FAIL, "Scanner failed on a file", f"{type(exc).__name__}: {str(exc)[:120]}", rel)
    except ScanIncomplete as exc:
        res.add(FAIL, "Static scan incomplete", f"{exc}; files after this point were not checked.", "")
    except Exception as exc:
        res.add(FAIL, "Static scan failed", f"{type(exc).__name__}: {str(exc)[:160]}", "")
    if osv and res.dependencies:
        _check_osv(res)
    res.finish()
    return res


def _toml_loads(text: str) -> dict:
    try:
        import tomllib
    except ImportError:  # Python 3.10
        import tomli as tomllib
    return tomllib.loads(text)


def _scan_member(res: ScanResult, tf: tarfile.TarFile, m: tarfile.TarInfo, rel: str, t_end: float) -> None:
    fh = tf.extractfile(m)
    if fh is None:
        return
    head = fh.read(MAX_FILE)
    tail = b""
    if m.size > MAX_FILE:
        if m.size > 2 * MAX_FILE:
            fh.seek(m.size - MAX_FILE)
        tail = fh.read(MAX_FILE)
    res.bytes_scanned += len(head) + len(tail)

    if _check_executable(res, rel, head):
        return
    ext = _ext(rel)
    if ext in RISKY_BLOB_EXT:
        sev, why = RISKY_BLOB_EXT[ext]
        res.add(sev, f"Committed {why}", "Cannot be reviewed as text; check where it came from.", rel)
    text, had_nul = _decode(head)
    if ext in BINARY_EXT and head.startswith(BINARY_MAGIC) and (text is None or had_nul):
        # e.g. a real .png: binary header and binary body. A "binary" file
        # that decodes cleanly as text is still scanned (polyglot trick).
        return
    if text is None and ext in BINARY_EXT:
        return  # an image/font/archive that really is one
    if text is None and head.startswith(BINARY_MAGIC) and ext not in SCRIPT_EXT:
        # Looks like a binary format under an unusual name; say so, so the skip is visible.
        res.add(INFO, "Binary file with an unusual extension was not scanned", "", rel)
        return
    if text is None:
        # Mostly non-printable but not a known binary type: a script can hide
        # behind a comment full of control bytes, so scan it anyway.
        sev = WARN if (ext in SCRIPT_EXT or not TEST_DIR.search(rel)) else INFO
        res.add(sev, "Mostly binary content in a file that is not a known binary type", "", rel)
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", head.decode("latin-1"))
    if m.size > MAX_FILE:
        res.partial_files += 1
        res.add(WARN, "Very large text file (only the start and end were scanned)", f"{m.size // 1024} KB", rel)
        tail_text, _ = _decode(tail)
        if tail_text:
            text = text + "\n" + tail_text
    if had_nul and ext not in BINARY_EXT:
        sev = WARN if ext in SCRIPT_EXT else INFO
        res.add(sev, "Text file contains NUL bytes (a trick to look binary)", "", rel)
    res.files_scanned += 1
    lines = _Lines(text)
    _scan_special_file(res, rel, text, lines)
    _scan_text(res, rel, text, t_end)


def _check_executable(res: ScanResult, rel: str, head: bytes) -> bool:
    for magic, kind in EXEC_MAGIC.items():
        if head.startswith(magic):
            res.add(WARN, f"Committed {kind}", "Prebuilt binaries cannot be reviewed; check where it came from.", rel)
            return True
    if head.startswith(b"MZ") and _ext(rel) in WIN_EXE_EXT and len(head) > 0x40:
        pe_off = int.from_bytes(head[0x3C:0x40], "little")
        if head[pe_off:pe_off + 4] == b"PE\x00\x00":
            res.add(WARN, "Committed Windows executable",
                    "Prebuilt binaries cannot be reviewed; check where it came from.", rel)
            return True
    return False


def _scan_text(res: ScanResult, rel: str, text: str, t_end: float) -> None:
    ext = _ext(rel)
    minified = bool(MINIFIED.search(rel))
    is_doc = ext in DOC_EXT
    is_data = ext in DATA_EXT
    lines = _Lines(text)

    def loc(offset: int) -> str:
        return f"{rel}:{lines.line_of(offset)}"

    # Per-line checks that need the line itself. split("\n"), not splitlines():
    # form feeds and other separators that interpreters treat as whitespace
    # must not break a match or shift line numbers.
    offset = 0
    for line in text.split("\n"):
        if len(line) > LONG_LINE and not minified and not is_data:
            sus = SUSPICIOUS_LONG.search(line)
            res.add(WARN if sus else INFO, "Extremely long line" + (" with eval/decoding (likely obfuscated payload)"
                    if sus else " (possibly generated or obfuscated)"), f"{len(line)} characters", loc(offset),
                    key=("longline", rel))
        offset += len(line) + 1
    if time.monotonic() > t_end:
        raise ScanIncomplete("the scan hit its time limit")

    for m in BIDI.finditer(text):
        res.add(WARN, "Hidden bidirectional Unicode control (Trojan Source)",
                "Code can look different from what actually runs.", loc(m.start()), key=("bidi", rel))
    if not is_doc:
        for m in ZERO_WIDTH.finditer(text):
            res.add(INFO, "Zero-width character in code", "", loc(m.start()), key=("zw", rel))
    if not minified:
        obf_hits = len(JS_OBF.findall(text))
        if obf_hits >= 20:
            res.add(WARN, "Obfuscated JavaScript (_0x… identifiers)", f"{obf_hits} obfuscated identifiers", rel)
        if not is_data:
            for m in LONG_B64.finditer(text):
                res.add(WARN, "Large encoded blob in code", f"{len(m.group(1))} base64 characters", loc(m.start()),
                        key=("b64blob", rel))

    # Rules run over the whole text (their patterns never cross a newline), and
    # once more over a copy where a call split after "(" or a trailing "\" is
    # joined back onto one line.
    joined, removed = _join_continuations(text)
    for rule in CODE_RULES:
        hit_lines = set()
        for m in rule.pattern.finditer(text):
            ln = lines.line_of(m.start())
            hit_lines.add(ln)
            _report_rule(res, rule, rel, ln, m, is_doc or is_data)
        if removed:
            for m in rule.pattern.finditer(joined):
                ln = _joined_line(joined, removed, m.start())
                if ln not in hit_lines:
                    hit_lines.add(ln)
                    _report_rule(res, rule, rel, ln, m, is_doc or is_data)
        if time.monotonic() > t_end:
            raise ScanIncomplete("the scan hit its time limit")

    if len(res.hosts) < MAX_HOSTS:
        for mu in URL.finditer(text):
            res.hosts.setdefault(mu.group(1).lower(), loc(mu.start()))
            if len(res.hosts) >= MAX_HOSTS:
                break
    if not is_doc and not is_data and len(res.ips) < MAX_HOSTS:
        for mi in IPV4.finditer(text):
            if _public_ip(mi.group(1)):
                res.ips.setdefault(mi.group(1), loc(mi.start()))
                if len(res.ips) >= MAX_HOSTS:
                    break


_CONTINUATION = re.compile(r"(\(|\\)[ \t]*\r?\n[ \t]*")


def _join_continuations(text: str):
    """Join lines broken right after '(' or a trailing backslash.

    Returns (joined_text, offsets) where offsets are the positions in the
    joined text at which a newline was removed, for line-number mapping.
    """
    out, removed, pos, shift = [], [], 0, 0
    for m in _CONTINUATION.finditer(text):
        out.append(text[pos:m.start()])
        keep = "(" if m.group(1) == "(" else " "
        out.append(keep)
        new_pos = m.start() - shift + len(keep)
        removed.append(new_pos)
        shift += (m.end() - m.start()) - len(keep)
        pos = m.end()
    if not removed:
        return text, []
    out.append(text[pos:])
    return "".join(out), removed


def _joined_line(joined: str, removed: list[int], offset: int) -> int:
    return joined.count("\n", 0, offset) + bisect.bisect_right(removed, offset) + 1


def _report_rule(res: ScanResult, rule: Rule, rel: str, line: int, m: re.Match, downgrade: bool) -> None:
    sev = rule.severity
    if downgrade and sev == FAIL:
        # mentioned in documentation or data, not code that runs (WARN stays WARN:
        # a .txt or .json file can still be run with `sh file`)
        sev = WARN
    line_start = m.string.rfind("\n", 0, m.start()) + 1
    line_end = m.string.find("\n", m.start())
    line_end = len(m.string) if line_end < 0 else min(line_end, line_start + 2000)
    snippet = _snippet(m.string[line_start:line_end], m.start() - line_start)
    res.add(sev, rule.title, snippet, f"{rel}:{line}", key=(rule.id, rel))


def _add_dep(res: ScanResult, eco: str, name: str, loc: str, counter: list) -> None:
    if counter[0] >= MAX_DEPS_PER_FILE:
        if counter[0] == MAX_DEPS_PER_FILE:
            counter[0] += 1
            res.add(WARN, "Too many dependencies in one file; the rest were not checked",
                    f"more than {MAX_DEPS_PER_FILE}", loc.rsplit(":", 1)[0])
        return
    counter[0] += 1
    res.dependencies.append((eco, name, loc))


_PY_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _npm_alias_target(spec: str) -> str:
    """'npm:evil-pkg@1.0' -> 'evil-pkg', 'npm:@scope/x@^2' -> '@scope/x'."""
    body = spec[4:]
    if body.startswith("@"):
        at = body.find("@", 1)
    else:
        at = body.find("@")
    return body if at < 0 else body[:at]


def _scan_special_file(res: ScanResult, rel: str, text: str, lines: _Lines) -> None:
    path = PurePosixPath(rel)
    name = path.name.lower()
    low = rel.lower()
    deps = [0]

    def loc_of(needle: str) -> str:
        i = text.find(needle)
        return f"{rel}:{lines.line_of(i) if i >= 0 else 1}"

    if name == "package.json":
        try:
            pkg = json.loads(text)
        except Exception:  # includes RecursionError on deeply nested junk
            res.add(INFO if TEST_DIR.search(rel) else WARN, "package.json could not be parsed",
                    "npm may still read it differently.", rel)
            return
        if not isinstance(pkg, dict):
            return
        scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
        for hook in NPM_LIFECYCLE:
            if hook in scripts:
                res.add(WARN, f"npm '{hook}' script runs automatically on npm install", str(scripts[hook])[:200],
                        loc_of('"' + hook + '"'))
        if pkg.get("gypfile") is True:
            res.add(WARN, "Native addon is compiled on npm install (gypfile)", "", loc_of('"gypfile"'))
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides"):
            sec = pkg.get(section)
            if not isinstance(sec, dict):
                continue
            for dep, spec in list(sec.items())[:MAX_DEPS_PER_FILE + 1]:
                dloc = loc_of('"' + str(dep) + '"')
                real = str(dep)
                if isinstance(spec, str) and spec.startswith("npm:"):
                    real = _npm_alias_target(spec)
                    res.add(INFO, "npm alias: a package is installed under another name", f"{dep} -> {real}", dloc,
                            key=("npm-alias", rel))
                _add_dep(res, "npm", real, dloc, deps)
                if isinstance(spec, str) and re.match(r"^(https?:|git(\+\w+)?:|github:|gitlab:|bitbucket:|"
                                                      r"file:(?!\.{1,2}/)|[\w-]+/[\w.-]+(#.*)?$)", spec):
                    res.add(INFO if TEST_DIR.search(rel) else WARN, "npm dependency installed from a URL or git repository, not the registry",
                            f"{dep}: {spec[:120]}", dloc, key=("npm-url", rel))

    elif name == "binding.gyp":
        res.add(WARN, "Native addon is compiled on npm install (binding.gyp runs build commands)", "", f"{rel}:1")

    elif name == "composer.json":
        try:
            data = json.loads(text)
        except Exception:
            return
        scripts = data.get("scripts") if isinstance(data, dict) and isinstance(data.get("scripts"), dict) else {}
        for hook in COMPOSER_HOOKS:
            if hook in scripts:
                res.add(WARN, f"Composer '{hook}' script runs automatically", str(scripts[hook])[:200],
                        loc_of('"' + hook + '"'))

    elif (name.startswith("requirements") and name.endswith((".txt", ".in"))) or \
            (path.parent.name.lower() == "requirements" and name.endswith((".txt", ".in"))):
        for i, line in enumerate(text.split("\n"), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if re.match(r"^(-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host)\b", s):
                res.add(WARN, "Custom package index (packages may not come from PyPI)", s[:160], f"{rel}:{i}")
            elif re.match(r"^(git\+|https?://|-e\s+(git\+|https?://))", s):
                res.add(WARN, "Python dependency installed from a URL or git repository", s[:160], f"{rel}:{i}",
                        key=("py-url", rel))
            elif not s.startswith("-"):
                m = _PY_NAME.match(s)
                if m:
                    _add_dep(res, "PyPI", m.group(1), f"{rel}:{i}", deps)

    elif name == "pyproject.toml":
        if "backend-path" in text:
            res.add(WARN, "Custom in-repository build backend runs on pip install", "", loc_of("backend-path"))
        try:
            data = _toml_loads(text)
        except Exception:
            return
        specs = []
        proj = data.get("project") if isinstance(data.get("project"), dict) else {}
        specs += list(proj.get("dependencies") or [])
        for group in (proj.get("optional-dependencies") or {}).values():
            specs += list(group or [])
        bs = data.get("build-system") if isinstance(data.get("build-system"), dict) else {}
        specs += list(bs.get("requires") or [])
        tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
        poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
        for sec in ("dependencies", "dev-dependencies"):
            if isinstance(poetry.get(sec), dict):
                specs += [k for k in poetry[sec] if k.lower() != "python"]
        for spec in specs[:MAX_DEPS_PER_FILE]:
            spec = str(spec)
            m = _PY_NAME.match(spec)
            if m:
                _add_dep(res, "PyPI", m.group(1), loc_of(m.group(1)), deps)
            if re.search(r"@\s*(git\+|https?://)", spec):
                res.add(WARN, "Python dependency installed from a URL or git repository", spec[:160],
                        loc_of(spec[:40]), key=("py-url", rel))

    elif name == "setup.cfg":
        in_req = False
        for i, line in enumerate(text.split("\n"), 1):
            if re.match(r"\s*(install_requires|setup_requires)\s*=", line):
                in_req = True
                continue
            if in_req:
                if line[:1] in (" ", "\t") and line.strip():
                    m = _PY_NAME.match(line)
                    if m:
                        _add_dep(res, "PyPI", m.group(1), f"{rel}:{i}", deps)
                else:
                    in_req = False

    elif name == "pipfile":
        try:
            data = _toml_loads(text)
            for sec in ("packages", "dev-packages"):
                for dep in list((data.get(sec) or {}).keys())[:MAX_DEPS_PER_FILE]:
                    _add_dep(res, "PyPI", dep, loc_of(dep), deps)
        except Exception:
            pass

    elif name == "setup.py":
        res.add(INFO, "setup.py runs as code during pip install", "Patterns inside it are scanned like any code.",
                f"{rel}:1")
        for i, line in enumerate(text.split("\n"), 1):
            if re.search(r"cmdclass\s*=|class\s+\w+\((install|develop|egg_info|build_py|build_ext)\)", line):
                res.add(WARN, "setup.py overrides an install step (runs custom code on pip install)",
                        line.strip()[:160], f"{rel}:{i}", key=("setup-cmdclass", rel))

    elif name in ("sitecustomize.py", "usercustomize.py") or name.endswith(".pth"):
        res.add(WARN, "Python startup hook (runs on every Python start once installed)", "", f"{rel}:1")

    elif name == "conftest.py":
        res.add(INFO, "pytest conftest.py runs when tests are run", "", f"{rel}:1")

    elif name == "build.rs":
        res.add(INFO, "Rust build script runs during cargo build", "", f"{rel}:1")

    elif low.endswith(".cargo/config.toml") or low.endswith(".cargo/config"):
        for key in ("runner", "rustc-wrapper", "linker", "[alias]"):
            if key in text:
                res.add(WARN, "Cargo config replaces a build tool or runner", key, loc_of(key))

    elif name.endswith(".gemspec"):
        if "extensions" in text:
            res.add(WARN, "Ruby gem builds a native extension on install", "", loc_of("extensions"))

    elif name in (".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf"):
        for i, line in enumerate(text.split("\n"), 1):
            if re.search(r"registry|index-url|npmRegistryServer|ignore-scripts\s*=\s*false|script-shell|yarnPath|"
                         r"node-options|onlyBuiltDependencies", line, re.I):
                res.add(WARN, "Package manager config changes where packages come from or what runs",
                        line.strip()[:160], f"{rel}:{i}", key=("pmconfig", rel))

    elif name in (".pnpmfile.cjs", ".pnpmfile.js"):
        res.add(WARN, "pnpm hook file runs during pnpm install", "", f"{rel}:1")

    elif name == ".envrc":
        res.add(WARN, "direnv file runs automatically when you cd into the folder (if direnv is installed)",
                "", f"{rel}:1")

    elif name in (".mise.toml", "mise.toml") and re.search(r"\[(tasks|hooks)|_\.source|_\.file", text):
        res.add(WARN, "mise config can run commands when you enter the folder", "", f"{rel}:1")

    elif low.endswith(".vscode/tasks.json") and re.search(r'"runOn"\s*:\s*"folderOpen"', text):
        res.add(WARN, "VS Code task runs automatically when the folder is opened",
                "Opening this folder in VS Code (with automatic tasks allowed) runs a command.",
                loc_of("folderOpen"))

    elif low.endswith(".vscode/settings.json"):
        for key in ("terminal.integrated.profiles", "terminal.integrated.env", "python.defaultInterpreterPath",
                    "git.path", "npm.packageManager", "eslint.runtime", "php.validate.executablePath"):
            if key in text:
                res.add(WARN, "VS Code workspace setting can point tools at a program in this repo",
                        key, loc_of(key))

    elif low.endswith(".vscode/launch.json"):
        res.add(INFO, "VS Code launch configuration (runs when you start debugging)", "", f"{rel}:1")

    elif low.startswith(".idea/") and ("runConfiguration" in text or "ExternalTools" in text):
        res.add(INFO, "JetBrains run configuration present", "", f"{rel}:1")

    elif low.startswith(".devcontainer/") and name.endswith(".json"):
        for key in ("postCreateCommand", "postStartCommand", "postAttachCommand", "initializeCommand"):
            if key in text:
                sev = WARN if key == "initializeCommand" else INFO
                res.add(sev, f"Dev container '{key}' runs a command" +
                        (" on your machine" if key == "initializeCommand" else " in the container"), "", loc_of(key))

    elif name == ".gitmodules":
        for i, line in enumerate(text.split("\n"), 1):
            m = re.match(r"\s*url\s*=\s*(\S+)", line)
            if m:
                url = m.group(1)
                sev = WARN if not url.startswith("https://") else INFO
                res.add(sev, "Git submodule (not fetched by safeclone; review before `git submodule update`)",
                        url[:160], f"{rel}:{i}", key=("submodule", rel))

    elif name == ".gitattributes":
        for i, line in enumerate(text.split("\n"), 1):
            for m in re.finditer(r"\b(filter|diff|merge)=(\S+)", line):
                if m.group(2) != "lfs":
                    res.add(WARN, f"Git {m.group(1)} driver configured (runs a program if your git config defines it)",
                            line.strip()[:160], f"{rel}:{i}", key=("gitattr", rel))

    elif name == ".lfsconfig":
        res.add(INFO, "Git LFS config present (LFS downloads were skipped)", text.strip()[:160], f"{rel}:1")


OSV_BATCH = 1000
OSV_MAX = 5000


def _check_osv(res: ScanResult, timeout: float = 15) -> None:
    """Ask OSV (osv.dev) whether any dependency is a known malicious package.

    Only package names and ecosystems are sent, never file contents.
    """
    seen: dict = {}
    for eco, name, loc in res.dependencies:
        seen.setdefault((eco, name.lower()), (name, loc))
    items = list(seen.items())
    if len(items) > OSV_MAX:
        res.add(WARN, "Too many dependencies to check against OSV",
                f"{len(items)} found, the first {OSV_MAX} were checked", "")
        items = items[:OSV_MAX]
    partial = 0
    for start in range(0, len(items), OSV_BATCH):
        chunk = items[start:start + OSV_BATCH]
        queries = [{"package": {"ecosystem": eco, "name": name}} for (eco, _), (name, _) in chunk]
        try:
            req = urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                         data=json.dumps({"queries": queries}).encode(),
                                         headers={"Content-Type": "application/json", "User-Agent": "safeclone"})
            with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https URL
                data = json.loads(r.read(5 * 1024 * 1024))
        except Exception as exc:
            res.add(INFO, "Could not check dependencies against the OSV malicious-package database",
                    str(exc)[:160], "")
            return
        for ((eco, _), (name, loc)), result in zip(chunk, data.get("results", [])):
            result = result or {}
            ids = [v.get("id", "") for v in result.get("vulns", []) or []]
            mal = [i for i in ids if i.startswith("MAL-")]
            if mal:
                res.add(FAIL, f"Known malicious {eco} package: {name}", ", ".join(mal[:5]), loc)
            elif result.get("next_page_token"):
                partial += 1
    if partial:
        res.add(INFO, "OSV returned partial results", f"{partial} package(s) have more advisories than one page", "")


def summary_lines(res: ScanResult) -> list[str]:
    from .report import clean
    lines = [f"Files scanned: {res.files_scanned}  ({res.bytes_scanned // 1024} KB, {res.partial_files} very large "
             f"files scanned only at start and end)", f"Dependencies found: {len(res.dependencies)}"]
    if res.hosts:
        hosts = sorted(res.hosts)[:60]
        lines.append(f"Web hosts referenced ({len(res.hosts)}): " + ", ".join(clean(h, 80) for h in hosts)
                     + (" ..." if len(res.hosts) > 60 else ""))
    if res.ips:
        lines.append("Public IP addresses in code: " +
                     ", ".join(f"{clean(ip, 40)} ({clean(loc, 120)})" for ip, loc in list(res.ips.items())[:20]))
    return lines
