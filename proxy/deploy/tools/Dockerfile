# Tools image for the acceptance matrix.
#
# Without real tools inside the boundary, every attempt fails with "command not found" (exit 127) and a matrix that
# counts non-zero exits as "enforced" would score 11/11 while proving nothing. The matrix treats 127 as INCONCLUSIVE
# precisely because of that, and this image exists so the attempts actually run.
FROM alpine:3.20
RUN apk add --no-cache \
        curl python3 py3-requests bind-tools netcat-openbsd nodejs ca-certificates git
WORKDIR /workspace
