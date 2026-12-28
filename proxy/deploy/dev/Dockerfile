# Development image for a TALOS session: the toolchain plus the services a session is allowed to run itself.
#
# Two things this image does that `alpine:3.20` cannot:
#   1. it creates the user *first* and runs as it, so nothing at startup needs CAP_CHOWN — which `--cap-drop ALL`
#      removes. That single fact is why `postgres:16-alpine` cannot start under the runner's posture.
#   2. its services put their state in directories the session owns, so a read-only root filesystem is fine.
#
# Run it with: --run-as 1000:1000 --tmpfs /var/lib/postgresql/data:uid=1000,gid=1000
#              --tmpfs /var/run/postgresql:uid=1000,gid=1000
FROM alpine:3.20

RUN apk add --no-cache \
        bash git curl ca-certificates \
        python3 py3-pip py3-requests \
        nodejs npm \
        postgresql16 postgresql16-client \
        redis sqlite \
        build-base \
    && addgroup -g 1000 dev \
    && adduser -D -u 1000 -G dev -s /bin/bash -h /home/dev dev \
    && mkdir -p /workspace /var/lib/postgresql/data /var/run/postgresql /data \
    && chown -R dev:dev /home/dev /workspace /var/lib/postgresql /var/run/postgresql /data

# The user is set before anything else the image does: a layer that needs to chown is a layer that cannot run under
# --cap-drop ALL.
USER dev
ENV HOME=/home/dev \
    PGDATA=/var/lib/postgresql/data \
    PATH=/usr/lib/postgresql16/bin:/home/dev/.local/bin:$PATH
WORKDIR /workspace

# Not a daemon: the runner keeps the container alive and `docker exec`s tool calls into it.
CMD ["sleep", "infinity"]
