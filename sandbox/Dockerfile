FROM python:3.12-slim

# Harden image: install nodejs for JS/TS detonation, create non-root sandbox user
RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && groupadd -g 1000 sandbox \
    && useradd -u 1000 -g 1000 -m -s /bin/sh sandbox \
    && mkdir -p /opt/runner \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint.py /opt/runner/entrypoint.py
RUN chown root:root /opt/runner/entrypoint.py && chmod 555 /opt/runner/entrypoint.py

USER sandbox
WORKDIR /tmp
ENTRYPOINT ["python3", "/opt/runner/entrypoint.py"]

