# safeclone sandbox image: where the untrusted repository is cloned and run.
# Based on the official Node image (Debian), which already ships git, Python 3,
# gcc/make and curl, so a typical README can be followed.
FROM mirror.gcr.io/library/node:22-bookworm
# Extra tools: pip/venv for Python projects, git-lfs, strace for process tracing.
RUN useradd -m -u 10001 -s /bin/bash runner \
 && mkdir -p /work && chown runner:runner /work \
 && git config --system core.hooksPath /dev/null \
 && git config --system protocol.file.allow never \
 && git config --system protocol.ext.allow never \
 && git config --system submodule.recurse false \
 && git config --system advice.detachedHead false
USER runner
WORKDIR /work
CMD ["sleep", "infinity"]
