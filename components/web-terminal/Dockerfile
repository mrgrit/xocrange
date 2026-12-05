FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
# The browser terminal of the lab (ADR 0016): a WebSocket on one side, the SSH client on the other.
# It opens shells on the attack terminal and the office PC with the lab account, and, when the installer lists it,
# on the installation host with the account the person types (ADR 0020). Nothing here scores or analyses.
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/* && \
    useradd --uid 65532 --user-group --no-create-home --home-dir /tmp --shell /usr/sbin/nologin terminal
COPY requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.lock
COPY server.py askpass.sh /app/
COPY static /app/static
RUN chmod 0755 /app/askpass.sh
USER 65532:65532
EXPOSE 8080
CMD ["python", "-B", "/app/server.py"]
