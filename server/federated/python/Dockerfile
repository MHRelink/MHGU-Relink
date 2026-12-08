# SPDX-License-Identifier: GPL-3.0-only

FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY mhgu_hub ./mhgu_hub

RUN mkdir -p /data && chown 65534:65534 /data
VOLUME ["/data"]
EXPOSE 39510/tcp 39510/udp 39511/tcp 39514/tcp
USER 65534:65534
ENTRYPOINT ["python3", "-m", "mhgu_hub", "-addr", ":39510", "-web", ":39511", "-identity", "/data/identity", "-federation-state", "/data/federation"]
