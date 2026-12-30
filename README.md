# safeclone

Clone and test an untrusted git repository in an isolated sandbox **before** it touches your machine.

```bash
safeclone git clone https://github.com/someone/some-repo
```

safeclone clones the repository inside a throwaway Docker container, records what it does on the network
and on disk, writes a report with a **PASS / WARN / FAIL** verdict, and only then offers to copy the repository
to your machine. The copy you get is the clean clone taken *before* any of the repository's code ran.

> Status: v0.1 (early). In v0.1 the AI that follows the README is your own Claude Code session (`/safeclone`).
> A built-in runner for the plain command line is planned for v0.2.

## Requirements

- Python 3.10+
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows or macOS) or Docker Engine (Linux), running

## Install

```bash
pipx install safeclone      # or: pipx install git+https://github.com/VRP2206/safeclone
pipx ensurepath             # once, so the safeclone command is on your PATH (needed by /safeclone)
safeclone doctor            # checks Docker and builds the sandbox images (a few minutes the first time)
```

[pipx](https://pipx.pypa.io/) keeps safeclone in its own environment. `pip install safeclone` works too, as
long as the `safeclone` command ends up on your PATH.

## Use it from Claude Code: `/safeclone`

```bash
safeclone setup-claude     # installs the /safeclone skill and the safeclone-runner agent into ~/.claude
claude mcp add --scope user safeclone -- safeclone mcp     # the command setup-claude prints
```

Restart Claude Code, then:

```
/safeclone https://github.com/someone/some-repo
```

Claude starts a sandbox session and shows the static scan. Then it hands the README to the `safeclone-runner`
subagent. That agent has **no shell on your machine at all**: its only tools are `sandbox_exec` and
`sandbox_read` from the safeclone MCP server, which run inside the sandbox. Repository text never reaches a
command line on your machine. Everything the sandbox returns is escaped and wrapped in markers with a random
token, so output cannot pretend to be safeclone. The runner's notes go into the report as opinion. The
verdict is computed only from evidence, is written once, and Claude asks you before copying anything.
Don't use the skill with permission prompts turned off.

The same steps are available on the command line:

```bash
safeclone session start 'https://github.com/someone/some-repo'   # prints SESSION_ID; exit 3 = static FAIL
safeclone session read <id> README.md
safeclone session exec <id> --timeout 300 -- 'npm install && npm test'   # exactly one quoted argument
safeclone session finish <id>              # exit 0 PASS, 4 WARN, 5 NOT TESTED, 3 FAIL
safeclone session copy <id> some-repo      # new folder in the current directory; never on FAIL
```

Sessions are stopped automatically after 2 hours.

## Usage (command line)

```bash
# Clone, inspect, then ask before copying to ./some-repo
safeclone git clone https://github.com/someone/some-repo

# Also run commands inside the sandbox and watch what they do
safeclone git clone https://github.com/someone/some-repo --exec "pip install -r requirements.txt" --exec "python main.py"

# Only produce the report, never copy
safeclone git clone https://github.com/someone/some-repo --no-copy
```

Reports are written to `./safeclone-reports/<repo>-<timestamp>/` (`report.txt`, `report.json` and raw logs).

## Static scan

Before anything runs, safeclone reads the clone (without extracting or executing it) and reports, with
`file:line` for each finding:

- **Things that run automatically**: npm `preinstall`/`postinstall`/`prepare` scripts, `setup.py` install
  overrides, in-repo Python build backends, VS Code tasks that run on folder open, workspace settings that point
  tools at repo files, dev container commands, `.envrc` (direnv), git filter drivers, submodules.
- **Known-bad patterns**: reverse shells, encoded payloads that get executed, download-and-run, PowerShell
  encoded commands, browser/keychain/wallet/Discord credential theft, chat-webhook exfiltration, persistence
  (cron, launch agents, Run keys, shell profiles), crypto miners, antivirus tampering, sandbox detection.
- **Obfuscation**: very long lines, packed `_0x…` JavaScript, large encoded blobs, hidden bidirectional Unicode
  (Trojan Source), zero-width characters, committed executables.
- **Dependencies**: custom package indexes, dependencies from URLs or git, and packages listed as malicious in
  the [OSV](https://osv.dev) database. Only package names are sent to OSV; use `--offline` to skip it.

Matches inside documentation are reported as WARN rather than FAIL.

## How the sandbox works

- The repository lives in a container with **no host folders mounted, no credentials**, all Linux capabilities
  dropped, `no-new-privileges`, and CPU, memory and process limits.
- The container sits on an **internal Docker network with no route to the internet**. Its only way out is a
  logging proxy that allows the git host while cloning, and only package registries (PyPI, npm, crates.io, ...)
  while the code runs. Every request, allowed or blocked, is recorded.
- A packet logger in the container's network namespace records **DNS lookups and any attempt to bypass the
  proxy** (raw TCP/UDP/ICMP). The sandbox's default route points at a "sinkhole" container that drops everything,
  so these attempts are seen with their destination and port, and never leave. They are treated as a FAIL.
- The internal network is created with an isolated gateway (Docker 27.1+), so the sandbox cannot reach services
  on the Docker host. The proxy only connects to public IP addresses on ports 443/80, so an allowed name cannot be
  pointed at your LAN, the Docker host or a cloud metadata service.
- Changes to files outside the repository (shell profiles, SSH keys, cron, system folders) are flagged.
- git runs with hooks disabled, submodules not fetched, `file://` and `ext::` transports blocked, and Git LFS
  downloads skipped.
- The copy you receive is checked for tricks that only work on macOS/Windows disks (case-colliding names,
  entries written through symlinks, reserved Windows names), active git hooks are removed, and `.git/config` is
  replaced with a clean one.
- Optional: `--runtime runsc` runs the sandbox under [gVisor](https://gvisor.dev/) for a stronger boundary.

### Limits

- Allowed package registries are reachable, and a determined attacker could use them (or services behind the
  same CDN) to send data out. The report shows which registries were contacted.
- Docker older than 27.1 cannot isolate the Docker host, and Docker older than 25.0.5 leaks DNS from internal
  networks. safeclone warns about both; please keep Docker Desktop up to date.

A container is not a perfect security boundary, and a well-written piece of malware can detect it is being
watched and stay quiet. A PASS means nothing suspicious was *seen*, not that the code is proven safe.
If no code was run, the verdict is NOT TESTED.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -m "not docker"   # fast unit tests
.venv/bin/pytest -m docker         # real containers + a local git server (needs Docker)
```

The Docker tests use a private network with a local git server instead of the internet
(`SAFECLONE_PROXY_NETWORK` tells the proxy which network to use as "outside").

## Reporting a security problem

Please see [SECURITY.md](SECURITY.md). Do not open a public issue for a sandbox escape.

## TO DO next
- Add compatibility to other coding harness
- upgrade the checking algorithm (some normal files are generating a warning when they should not)
- Add more check (e.g a set how in isolation)

## License

MIT
