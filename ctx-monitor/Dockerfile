# safeclone monitor image: logging proxy + packet logger sidecar.
# Pure Python, no extra packages, so it is small and easy to audit.
FROM mirror.gcr.io/library/python:3.12-slim
RUN useradd -M -u 10001 -s /usr/sbin/nologin safeclone
COPY proxy.py sniffer.py netsetup.py /opt/safeclone/
USER safeclone
CMD ["python", "-u", "/opt/safeclone/proxy.py"]
