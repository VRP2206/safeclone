# Security policy

safeclone runs code that may be malicious, so bugs in its isolation matter.

## Reporting

Please report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/VRP2206/safeclone/security/advisories/new) for this
repository. Do not open a public issue for:

- a way for code in the sandbox to reach the host, the LAN, the Docker host, or the internet outside the
  allowlist without it being recorded;
- a way to change the verdict or hide evidence from the report;
- a way for repository content to make the `/safeclone` skill or the runner agent act on the host;
- a way for the copied repository to do something on checkout or open (hooks, config, path tricks).

You should get an answer within 7 days. Please include the safeclone version, your OS and Docker version,
and a test repository or steps that reproduce the problem.

## What safeclone does not promise

A PASS means nothing suspicious was *seen* during the run. It is not proof that the code is safe: malware
can detect the sandbox and stay quiet, wait longer than the run, or use an allowed package registry to send
data. Container escapes in Docker or the kernel are out of scope here (report them to Docker or your OS
vendor), though we are glad to hear about ways to harden safeclone against them, such as `--runtime runsc`.
