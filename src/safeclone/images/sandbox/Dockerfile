# safeclone sandbox image: where the untrusted repository is cloned and run.
# Based on the official Node image (Debian), which already ships git, Python 3,
# gcc/make and curl, so a typical README can be followed.
FROM node:22-bookworm@sha256:a9d1a8d55c021ed343f07bf360b214da01a663c00e1ea1ab925e64b296611a31
# Extra tools: pip/venv for Python projects, git-lfs, strace for process tracing.
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-pip python3-venv git-lfs strace \
 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 10001 -s /bin/bash runner \
 && mkdir -p /work && chown runner:runner /work \
 && git config --system core.hooksPath /dev/null \
 && git config --system protocol.file.allow never \
 && git config --system protocol.ext.allow never \
 && git config --system submodule.recurse false \
 && git config --system core.protectHFS true \
 && git config --system core.protectNTFS true \
 && git config --system advice.detachedHead false
# The sandbox is thrown away after each run, so let pip install straight into
# it (PEP 668 would otherwise refuse `pip install` outside a venv). As a
# non-root user pip falls back to ~/.local, so add its bin to PATH (last, so
# repository code cannot shadow the tools safeclone itself calls).
ENV PIP_BREAK_SYSTEM_PACKAGES=1 \
    PATH=$PATH:/home/runner/.local/bin
USER runner
WORKDIR /work
CMD ["sleep", "infinity"]
