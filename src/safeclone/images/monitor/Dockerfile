# safeclone monitor image: logging proxy + packet logger sidecar.
# Pure Python, no extra packages, so it is small and easy to audit.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN useradd -M -u 10001 -s /usr/sbin/nologin safeclone
COPY proxy.py sniffer.py netsetup.py /opt/safeclone/
USER safeclone
CMD ["python", "-u", "/opt/safeclone/proxy.py"]
