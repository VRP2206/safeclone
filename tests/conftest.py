import shutil
import subprocess

import pytest

from safeclone import docker


def _docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


@pytest.fixture(scope="session")
def fake_internet():
    """A private network with a local git server, standing in for the internet.

    Yields (network_name, server_host, repo_url_template). Repositories are
    created by calling the returned `make_repo(name, files)` function.
    """
    if not _docker_ok():
        pytest.skip("Docker is not available")
    # The local git server is on a private network and port 8080, which the
    # proxy refuses in normal use. Tests that check that refusal unset this.
    mp = pytest.MonkeyPatch()
    mp.setenv("SAFECLONE_UNSAFE_TEST_UPSTREAM", "1")
    net = "safeclone-test-fakenet"
    server = "safeclone-test-gitserver"
    subprocess.run(["docker", "rm", "-f", server], capture_output=True)
    subprocess.run(["docker", "network", "rm", net], capture_output=True)
    subprocess.run(["docker", "network", "create", net], check=True, capture_output=True)
    image = docker.ensure_image("sandbox")
    subprocess.run([
        "docker", "run", "-d", "--name", server, "--network", net, "--network-alias", "gitserver",
        "--entrypoint", "bash", image, "-c",
        "mkdir -p /work/srv && cd /work/srv && python3 -m http.server 8080",
    ], check=True, capture_output=True)

    def make_repo(name: str, files: dict[str, str]) -> str:
        script = ["set -e", f"rm -rf /tmp/{name} && mkdir -p /tmp/{name} && cd /tmp/{name}", "git init -q -b main"]
        for path, content in files.items():
            script.append(f"mkdir -p \"$(dirname '{path}')\"")
            script.append(f"cat > '{path}' <<'SAFECLONE_EOF'\n{content}\nSAFECLONE_EOF")
        script += [
            "git add -A && git -c user.name=t -c user.email=t@t commit -qm init",
            f"rm -rf /work/srv/{name}.git"
            f" && git -c protocol.file.allow=always clone -q --bare /tmp/{name} /work/srv/{name}.git",
            f"cd /work/srv/{name}.git && git update-server-info",
        ]
        subprocess.run(["docker", "exec", server, "bash", "-c", "\n".join(script)], check=True, capture_output=True)
        return f"http://gitserver:8080/{name}.git"

    yield net, "gitserver", make_repo
    mp.undo()
    subprocess.run(["docker", "rm", "-f", server], capture_output=True)
    subprocess.run(["docker", "network", "rm", net], capture_output=True)
