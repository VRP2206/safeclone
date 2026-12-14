"""Static scan of the cloned repository, before any of its code runs.

The scan reads the pristine snapshot tar directly (nothing is extracted or
executed) and looks for:

- things that run automatically: install scripts, editor tasks that run when
  a folder is opened, direnv files, git filter drivers, submodules
- known-bad code patterns: reverse shells, encoded payloads that are executed,
  credential and wallet theft paths, crypto miners, exfiltration webhooks,
  persistence (cron, launch agents, Windows Run keys, scheduled tasks)
- obfuscation: very long lines, packed JavaScript, hidden Unicode controls
- dependency trickery: custom package indexes, dependencies from URLs, and
  packages known to be malicious (OSV database, optional network lookup)

Every finding carries `path:line` so the user can look at the exact spot.
"""

from __future__ import annotations

import json
import re
import tarfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .report import FAIL, INFO, WARN, Finding

MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 300 * 1024 * 1024
MAX_FINDINGS_PER_RULE = 20
LONG_LINE = 5000

TEXT_EXT = {
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ps1", ".psm1",
    ".bat", ".cmd", ".vbs", ".rb", ".pl", ".php", ".go", ".rs", ".java", ".kt", ".c", ".cc", ".cpp", ".h",
    ".cs", ".lua", ".json", ".toml", ".yaml", ".yml", ".cfg", ".ini", ".txt", ".md", ".mk", ".gradle",
    ".swift", ".r", ".ipynb", ".html", ".htm", ".vue", ".svelte", ".applescript", ".scpt", ".fish",
}
TEXT_NAMES = {"makefile", "dockerfile", "gemfile", "rakefile", "procfile", "justfile", ".envrc", "setup.cfg",
              "requirements.txt", ".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", ".gitattributes",
              ".gitmodules", ".lfsconfig", "build.rs", "package.json"}
MINIFIED = re.compile(r"(\.min\.(js|css)|bundle\.js|dist/|vendor/|node_modules/|\.map$|package-lock\.json$|"
                      r"yarn\.lock$|pnpm-lock\.yaml$|poetry\.lock$|Cargo\.lock$|\.ipynb$)", re.I)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    pattern: re.Pattern


def _r(id, sev, title, pat, flags=re.I):
    return Rule(id, sev, title, re.compile(pat, flags))


CODE_RULES = [
    # Reverse shells and remote command channels
    _r("revshell-devtcp", FAIL, "Reverse shell pattern (/dev/tcp)", r"/dev/(tcp|udp)/[\w.$\{\}-]+/\d+"),
    _r("revshell-nc", FAIL, "Reverse shell pattern (netcat -e)", r"\b(nc|ncat|netcat)\b[^\n]{0,40}\s-(e|c)\s"),
    _r("revshell-bashi", FAIL, "Interactive shell redirected to the network", r"\b(bash|sh)\s+-i\s*[>&]+"),
    _r("revshell-py", FAIL, "Python reverse shell pattern",
       r"socket\.socket\([^\n]{0,200}(dup2|subprocess\.call\(\[?['\"]/bin/(ba)?sh)"),
    # Download and run
    _r("curl-pipe-sh", WARN, "Downloads a script and runs it", r"\b(curl|wget)\b[^\n|]{0,300}\|\s*(sudo\s+)?(ba|z)?sh\b"),
    _r("iex-download", FAIL, "PowerShell downloads and runs code",
       r"(iex|invoke-expression)\s*\(?\s*\(?\s*(new-object\s+net\.webclient|iwr|invoke-webrequest|irm)"),
    _r("ps-encoded", FAIL, "PowerShell encoded command", r"powershell(\.exe)?[^\n]{0,80}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"),
    _r("lolbins", WARN, "Windows living-off-the-land binary",
       r"\b(certutil(\.exe)?\s+-(decode|urlcache)|mshta(\.exe)?\s+(http|vbscript|javascript)|regsvr32[^\n]{0,40}/i:http|"
       r"rundll32(\.exe)?[^\n]{0,60}javascript:|bitsadmin[^\n]{0,40}/transfer)"),
    # Encoded payloads that get executed
    _r("exec-b64-py", FAIL, "Executes decoded/decompressed data (Python)",
       r"\b(exec|eval)\s*\(\s*[^\n]{0,80}(b64decode|b32decode|a85decode|decompress|unhexlify|marshal\.loads|codecs\.decode)"),
    _r("exec-b64-js", FAIL, "Executes decoded data (JavaScript)",
       r"\b(eval|Function|execSync|exec)\s*\(\s*[^\n]{0,80}(atob\s*\(|Buffer\.from\([^\n]{0,200}['\"](base64|hex)['\"])"),
    _r("b64-to-shell", FAIL, "Decoded data piped into a shell", r"base64\s+(-d|--decode)[^\n]{0,40}\|\s*(ba|z)?sh\b"),
    _r("marshal-loads", WARN, "Loads marshalled Python bytecode", r"\bmarshal\.loads\s*\("),
    _r("dynamic-import-b64", WARN, "Builds an import name at runtime", r"__import__\s*\(\s*['\"](base64|zlib|marshal)['\"]"),
    # Credential and wallet theft
    _r("cred-ssh", WARN, "Reads SSH private keys", r"\.ssh/(id_rsa|id_ed25519|id_ecdsa|id_dsa)\b"),
    _r("cred-cloud", WARN, "Reads cloud credentials", r"\.aws/credentials|\.config/gcloud|\.azure/|\.kube/config|\.docker/config\.json"),
    _r("cred-browser", FAIL, "Reads browser password or cookie stores",
       r"[\\/](Login Data|Local State|Web Data|Network[\\/]+Cookies)\b|User Data[\\/]+Default|\bkey4\.db\b|"
       r"\blogins\.json\b|Library/Application Support/(Google/Chrome|BraveSoftware|Firefox)", flags=0),
    _r("cred-keychain", FAIL, "Dumps the macOS keychain", r"security\s+(find-generic-password|find-internet-password|dump-keychain)"),
    _r("cred-wallet", FAIL, "Reads crypto wallets",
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
    _r("persist-shellrc", WARN, "Modifies shell startup files", r">>\s*~?/?[^\s]*\.(bashrc|zshrc|profile|bash_profile)\b"),
    # Miners
    _r("miner", FAIL, "Crypto miner", r"stratum\+(tcp|ssl)://|\bxmrig\b|\bminerd\b|cryptonight|nicehash"),
    # Anti-analysis
    _r("anti-sandbox", WARN, "Checks whether it runs in a VM or sandbox",
       r"/\.dockerenv|VBoxService|vmtoolsd|\bQEMU\b[^\n]{0,30}(check|detect)|IsDebuggerPresent|sys\.gettrace\(\)"),
    _r("disable-defender", FAIL, "Tries to disable antivirus", r"Set-MpPreference[^\n]{0,60}-Disable|Add-MpPreference[^\n]{0,30}-ExclusionPath"),
]

BIDI = re.compile("[‪-‮⁦-⁩]")
ZERO_WIDTH = re.compile("[​-‍⁠﻿]")
JS_OBF = re.compile(r"_0x[0-9a-f]{4,6}")
LONG_B64 = re.compile(r"['\"]([A-Za-z0-9+/]{400,}={0,2})['\"]")
URL = re.compile(r"\bhttps?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?")
IPV4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")

EXEC_MAGIC = {b"\x7fELF": "Linux executable", b"MZ": "Windows executable", b"\xcf\xfa\xed\xfe": "macOS executable",
              b"\xca\xfe\xba\xbe": "macOS universal binary", b"\xfe\xed\xfa\xcf": "macOS executable"}

NPM_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare")


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    skipped_large: int = 0
    hosts: dict[str, str] = field(default_factory=dict)   # host -> first location
    ips: dict[str, str] = field(default_factory=dict)     # public IP -> first location
    dependencies: list[tuple[str, str, str]] = field(default_factory=list)  # (ecosystem, name, location)

    def add(self, sev, title, detail, location):
        self.findings.append(Finding(sev, title, detail, location))


def _is_text_candidate(path: str) -> bool:
    p = PurePosixPath(path)
    return p.suffix.lower() in TEXT_EXT or p.name.lower() in TEXT_NAMES or p.suffix == ""


def _snippet(line: str, start: int = 0) -> str:
    a = max(0, start - 40)
    s = line[a:a + 160].strip()
    return s


def _public_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not ip.startswith(("0.", "255."))


def scan_tar(tar_path: Path, top: str = "repo", osv: bool = True) -> ScanResult:
    res = ScanResult()
    per_rule: dict[str, int] = {}
    with tarfile.open(tar_path) as tf:
        for m in tf:
            parts = m.name.split("/")
            if not parts or parts[0] != top or len(parts) < 2:
                continue
            rel = "/".join(parts[1:])
            if rel == ".git" or rel.startswith(".git/"):
                continue
            if m.issym():
                continue
            if not m.isfile():
                continue
            if m.size > MAX_FILE or res.bytes_scanned > MAX_TOTAL:
                res.skipped_large += 1
                fh = tf.extractfile(m)
                head = fh.read(4) if fh else b""
                _check_binary(res, rel, head)
                continue
            fh = tf.extractfile(m)
            if fh is None:
                continue
            data = fh.read()
            res.bytes_scanned += len(data)
            if _check_binary(res, rel, data[:4]):
                continue
            if b"\x00" in data[:8192]:
                continue
            if not _is_text_candidate(rel):
                continue
            res.files_scanned += 1
            text = data.decode("utf-8", errors="replace")
            _scan_special_file(res, rel, text)
            _scan_text(res, rel, text, per_rule)
    if osv and res.dependencies:
        _check_osv(res)
    return res


def _check_binary(res: ScanResult, rel: str, head: bytes) -> bool:
    for magic, kind in EXEC_MAGIC.items():
        if head.startswith(magic):
            if magic == b"MZ" and not rel.lower().endswith((".exe", ".dll", ".scr", ".sys", ".com", ".bin", "")):
                continue
            res.add(WARN, f"Committed {kind}", "Prebuilt binaries cannot be reviewed; check where it came from.", rel)
            return True
    return False


def _scan_text(res: ScanResult, rel: str, text: str, per_rule: dict[str, int]) -> None:
    minified = bool(MINIFIED.search(rel))
    is_doc = rel.lower().endswith((".md", ".txt", ".rst", ".html", ".htm"))
    obf_hits = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        loc = f"{rel}:{lineno}"
        if BIDI.search(line):
            _limited(res, per_rule, "bidi", WARN, "Hidden bidirectional Unicode control (Trojan Source)",
                     "Code can look different from what actually runs.", loc)
        if not is_doc and ZERO_WIDTH.search(line.lstrip("﻿") if lineno == 1 else line):
            _limited(res, per_rule, "zw", INFO, "Zero-width character in code", _snippet(line), loc)
        if len(line) > LONG_LINE and not minified:
            _limited(res, per_rule, "longline", WARN, "Extremely long line (possible obfuscated payload)",
                     f"{len(line)} characters", loc)
            line_for_rules = line[:20000]
        else:
            line_for_rules = line
        obf_hits += len(JS_OBF.findall(line_for_rules)) if not minified else 0
        if not minified:
            mb = LONG_B64.search(line_for_rules)
            if mb:
                _limited(res, per_rule, "b64blob", WARN, "Large encoded blob in code",
                         f"{len(mb.group(1))} base64 characters", loc)
        for rule in CODE_RULES:
            m = rule.pattern.search(line_for_rules)
            if m:
                sev = rule.severity
                if is_doc and sev == FAIL:
                    sev = WARN  # mentioned in documentation, not code that runs
                _limited(res, per_rule, rule.id, sev, rule.title, _snippet(line_for_rules, m.start()), loc)
        for mu in URL.finditer(line_for_rules):
            res.hosts.setdefault(mu.group(1).lower(), loc)
        if not is_doc:
            for mi in IPV4.finditer(line_for_rules):
                if _public_ip(mi.group(1)):
                    res.ips.setdefault(mi.group(1), loc)
    if obf_hits >= 20:
        res.add(WARN, "Obfuscated JavaScript (_0x… identifiers)", f"{obf_hits} obfuscated identifiers", rel)


def _limited(res, per_rule, key, sev, title, detail, loc):
    n = per_rule.get(key, 0)
    per_rule[key] = n + 1
    if n < MAX_FINDINGS_PER_RULE:
        res.add(sev, title, detail, loc)
    elif n == MAX_FINDINGS_PER_RULE:
        res.add(INFO, f"{title}: more matches not listed", "", loc)


def _line_of(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _scan_special_file(res: ScanResult, rel: str, text: str) -> None:
    name = PurePosixPath(rel).name.lower()

    if name == "package.json":
        try:
            pkg = json.loads(text)
        except ValueError:
            return
        if not isinstance(pkg, dict):
            return
        scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
        for hook in NPM_LIFECYCLE:
            if hook in scripts:
                cmd = str(scripts[hook])
                quoted = '"' + hook + '"'
                res.add(WARN, f"npm '{hook}' script runs automatically on npm install", cmd[:200],
                        f"{rel}:{_line_of(text, quoted)}")
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = pkg.get(section)
            if isinstance(deps, dict):
                for dep, spec in deps.items():
                    quoted = '"' + str(dep) + '"'
                    loc = f"{rel}:{_line_of(text, quoted)}"
                    res.dependencies.append(("npm", str(dep), loc))
                    if isinstance(spec, str) and re.match(r"^(https?:|git(\+\w+)?:|github:|file:|[\w-]+/[\w.-]+$)", spec):
                        res.add(WARN, "npm dependency installed from a URL or git repository, not the registry",
                                f"{dep}: {spec[:120]}", loc)

    elif name in ("requirements.txt",) or (name.startswith("requirements") and name.endswith(".txt")):
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if re.match(r"^(-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host)\b", s):
                res.add(WARN, "Custom package index (packages may not come from PyPI)", s[:160], f"{rel}:{i}")
            elif re.match(r"^(git\+|https?://|-e\s+(git\+|https?://))", s):
                res.add(WARN, "Python dependency installed from a URL or git repository", s[:160], f"{rel}:{i}")
            else:
                m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", s)
                if m and not s.startswith("-"):
                    res.dependencies.append(("PyPI", m.group(1), f"{rel}:{i}"))

    elif name == "pyproject.toml":
        if "backend-path" in text:
            res.add(WARN, "Custom in-repository build backend runs on pip install", "",
                    f"{rel}:{_line_of(text, 'backend-path')}")
        try:
            import tomllib
            data = tomllib.loads(text)
            for dep in (data.get("project", {}) or {}).get("dependencies", []) or []:
                m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", str(dep))
                if m:
                    res.dependencies.append(("PyPI", m.group(1), f"{rel}:{_line_of(text, m.group(1))}"))
                if "@" in str(dep) and re.search(r"@\s*(git\+|https?://)", str(dep)):
                    res.add(WARN, "Python dependency installed from a URL or git repository", str(dep)[:160],
                            f"{rel}:{_line_of(text, m.group(1) if m else str(dep))}")
        except Exception:
            pass

    elif name == "setup.py":
        res.add(INFO, "setup.py runs as code during pip install", "Patterns inside it are scanned like any code.",
                f"{rel}:1")
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"cmdclass\s*=|class\s+\w+\((install|develop|egg_info|build_py)\)", line):
                res.add(WARN, "setup.py overrides an install step (runs custom code on pip install)",
                        line.strip()[:160], f"{rel}:{i}")

    elif name == "build.rs":
        res.add(INFO, "Rust build script runs during cargo build", "", f"{rel}:1")

    elif name in (".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf"):
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"registry|index-url|npmRegistryServer|ignore-scripts\s*=\s*false", line, re.I):
                res.add(WARN, "Package manager config overrides where packages come from", line.strip()[:160],
                        f"{rel}:{i}")

    elif name == ".envrc":
        res.add(WARN, "direnv file runs automatically when you cd into the folder (if direnv is installed)",
                "", f"{rel}:1")

    elif rel.lower() in (".vscode/tasks.json",) and re.search(r'"runOn"\s*:\s*"folderOpen"', text):
        res.add(WARN, "VS Code task runs automatically when the folder is opened",
                "Opening this folder in VS Code (with automatic tasks allowed) runs a command.",
                f"{rel}:{_line_of(text, 'folderOpen')}")

    elif rel.lower() == ".vscode/settings.json":
        for key in ("terminal.integrated.profiles", "terminal.integrated.env", "python.defaultInterpreterPath",
                    "git.path", "npm.packageManager", "eslint.runtime", "php.validate.executablePath"):
            if key in text:
                res.add(WARN, "VS Code workspace setting can point tools at a program in this repo",
                        key, f"{rel}:{_line_of(text, key)}")

    elif rel.lower().startswith(".devcontainer/") and name.endswith(".json"):
        for key in ("postCreateCommand", "postStartCommand", "postAttachCommand", "initializeCommand"):
            if key in text:
                sev = WARN if key == "initializeCommand" else INFO
                res.add(sev, f"Dev container '{key}' runs a command" +
                        (" on your machine" if key == "initializeCommand" else " in the container"),
                        "", f"{rel}:{_line_of(text, key)}")

    elif name == ".gitmodules":
        for i, line in enumerate(text.splitlines(), 1):
            m = re.match(r"\s*url\s*=\s*(\S+)", line)
            if m:
                url = m.group(1)
                sev = WARN if not url.startswith("https://") else INFO
                res.add(sev, "Git submodule (not fetched by safeclone; review before `git submodule update`)",
                        url[:160], f"{rel}:{i}")

    elif name == ".gitattributes":
        for i, line in enumerate(text.splitlines(), 1):
            m = re.search(r"\b(filter|diff|merge)=(\S+)", line)
            if m and m.group(2) not in ("lfs",) and not m.group(2).startswith(("-", "binary", "text", "union")):
                res.add(WARN, f"Git {m.group(1)} driver configured (runs a program if your git config defines it)",
                        line.strip()[:160], f"{rel}:{i}")

    elif name == ".lfsconfig":
        res.add(INFO, "Git LFS config present (LFS downloads were skipped)", text.strip()[:160], f"{rel}:1")


def _check_osv(res: ScanResult, timeout: float = 15) -> None:
    """Ask OSV (osv.dev) whether any dependency is a known malicious package.

    Only package names and ecosystems are sent, never file contents.
    """
    seen = {}
    for eco, name, loc in res.dependencies:
        seen.setdefault((eco, name.lower()), (name, loc))
    items = list(seen.items())[:1000]
    if not items:
        return
    queries = [{"package": {"ecosystem": eco, "name": name}} for (eco, _), (name, _) in items]
    try:
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=json.dumps({"queries": queries}).encode(),
                                     headers={"Content-Type": "application/json", "User-Agent": "safeclone"})
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https URL
            data = json.loads(r.read(5 * 1024 * 1024))
    except Exception as exc:
        res.add(INFO, "Could not check dependencies against the OSV malicious-package database", str(exc)[:160], "")
        return
    for ((eco, _), (name, loc)), result in zip(items, data.get("results", [])):
        ids = [v.get("id", "") for v in (result or {}).get("vulns", []) or []]
        mal = [i for i in ids if i.startswith("MAL-")]
        if mal:
            res.add(FAIL, f"Known malicious {eco} package: {name}", ", ".join(mal[:5]), loc)


def summary_lines(res: ScanResult) -> list[str]:
    from .report import clean
    lines = [f"Files scanned: {res.files_scanned}  ({res.bytes_scanned // 1024} KB, {res.skipped_large} large files "
             f"skipped)", f"Dependencies found: {len(res.dependencies)}"]
    if res.hosts:
        hosts = sorted(res.hosts)[:60]
        lines.append(f"Web hosts referenced ({len(res.hosts)}): " + ", ".join(clean(h, 80) for h in hosts)
                     + (" ..." if len(res.hosts) > 60 else ""))
    if res.ips:
        lines.append("Public IP addresses in code: " +
                     ", ".join(f"{clean(ip, 40)} ({clean(loc, 120)})" for ip, loc in list(res.ips.items())[:20]))
    return lines
