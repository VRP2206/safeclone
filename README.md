# safeclone

Clone and test an untrusted git repository in an isolated sandbox **before** it touches your machine.

```bash
safeclone git clone https://github.com/someone/some-repo
```

safeclone clones the repository inside a throwaway Docker container, records what it does on the network
and on disk, writes a report with a **PASS / WARN / FAIL** verdict, and only then offers to copy the repository
to your machine. The copy you get is the clean clone taken *before* any of the repository's code ran.

> Status: early development (v0.1 in progress). Static scanning and the AI agent that follows the README are coming next.

## Requirements

- Python 3.10+
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows or macOS) or Docker Engine (Linux), running

## Install

```bash
pipx install safeclone      # once published
safeclone doctor            # checks Docker and builds the sandbox images
```

## Usage

```bash
# Clone, inspect, then ask before copying to ./some-repo
safeclone git clone https://github.com/someone/some-repo

# Also run commands inside the sandbox and watch what they do
safeclone git clone https://github.com/someone/some-repo --exec "pip install -r requirements.txt" --exec "python main.py"

# Only produce the report, never copy
safeclone git clone https://github.com/someone/some-repo --no-copy
```

Reports are written to `./safeclone-reports/<repo>-<timestamp>/` (`report.txt`, `report.json` and raw logs).

## How the sandbox works

- The repository lives in a container with **no host folders mounted, no credentials**, all Linux capabilities
  dropped, `no-new-privileges`, and CPU, memory and process limits.
- The container sits on an **internal Docker network with no route to the internet**. Its only way out is a
  logging proxy that allows the git host while cloning, and only package registries (PyPI, npm, crates.io, ...)
  while the code runs. Every request, allowed or blocked, is recorded.
- A packet logger in the container's network namespace records **DNS lookups and any attempt to bypass the
  proxy** (raw TCP/UDP/ICMP). The sandbox's default route points at a "sinkhole" container that drops everything,
  so these attempts are seen with their destination and port, and never leave. They are treated as a FAIL.
- Changes to files outside the repository (shell profiles, SSH keys, cron, system folders) are flagged.
- git runs with hooks disabled, submodules not fetched, `file://` and `ext::` transports blocked, and Git LFS
  downloads skipped.
- Optional: `--runtime runsc` runs the sandbox under [gVisor](https://gvisor.dev/) for a stronger boundary.

### Limits

A container is not a perfect security boundary, and a well-written piece of malware can detect it is being
watched and stay quiet. A PASS means nothing suspicious was *seen*, not that the code is proven safe.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -m "not docker"   # fast unit tests
.venv/bin/pytest -m docker         # real containers + a local git server (needs Docker)
```

The Docker tests use a private network with a local git server instead of the internet
(`SAFECLONE_PROXY_NETWORK` tells the proxy which network to use as "outside").

## License

MIT
