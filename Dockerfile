# syntax=docker/dockerfile:1
#
# sinkhole in a container.
#
#   docker build -t sinkhole .
#   docker compose up -d          # see docker-compose.yml
#
# Runs as an unprivileged user. Binding port 53 as non-root works because
# Docker (20.10+) sets net.ipv4.ip_unprivileged_port_start=0 inside the
# container's network namespace; docker-compose.yml also sets it explicitly.
# See the README "Docker" section for engines where that is not allowed.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SINKHOLE_CONFIG=/etc/sinkhole/sinkhole.toml

RUN groupadd --system sinkhole \
    && useradd --system --gid sinkhole --home-dir /var/lib/sinkhole --no-create-home \
       --shell /usr/sbin/nologin sinkhole

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY sinkhole ./sinkhole
RUN pip install . && rm -rf /src

# Container config: data in /var/lib/sinkhole, lists in /etc/sinkhole/blocklists,
# dashboard listening on all container interfaces (publish it carefully).
COPY blocklists /etc/sinkhole/blocklists
COPY config/sinkhole.toml /tmp/sinkhole.toml
RUN sed -e 's#^data_dir = .*#data_dir = "/var/lib/sinkhole"#' \
        -e 's#"\.\./blocklists/#"/etc/sinkhole/blocklists/#g' \
        -e '/^\[dashboard\]/,/^\[/ s#^bind = .*#bind = "0.0.0.0"#' \
        /tmp/sinkhole.toml > /etc/sinkhole/sinkhole.toml \
    && rm /tmp/sinkhole.toml \
    && sinkhole --config /etc/sinkhole/sinkhole.toml check example.com > /dev/null \
    && install -d -o sinkhole -g sinkhole -m 750 /var/lib/sinkhole

WORKDIR /var/lib/sinkhole
USER sinkhole

EXPOSE 53/udp 53/tcp 8053/tcp
VOLUME ["/etc/sinkhole", "/var/lib/sinkhole"]

# The DoH canary is answered locally (NXDOMAIN), so this checks the DNS
# listener without depending on any upstream resolver.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["sinkhole", "query", "use-application-dns.net", "-s", "127.0.0.1:53", "--timeout", "2"]

CMD ["sinkhole", "run"]
