#!/usr/bin/env bash
# Builds tiny Docker images with known problems for testing slimdock.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$SCRIPT_DIR"

# --- Image 1: deleted secret + apt cache ---
TMPDIR1=$(mktemp -d)
cat > "$TMPDIR1/Dockerfile" <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl
RUN echo "sk=supersecretkey123" > /tmp/secret.txt
RUN rm /tmp/secret.txt
RUN rm -rf /var/lib/apt/lists/*
COPY empty.txt /tmp/
EOF
touch "$TMPDIR1/empty.txt"
docker build -t slimdock-test-deleted-secret "$TMPDIR1" -f "$TMPDIR1/Dockerfile"
docker save slimdock-test-deleted-secret -o "$OUT_DIR/deleted-secret.tar"
docker rmi slimdock-test-deleted-secret 2>/dev/null || true
rm -rf "$TMPDIR1"
echo "Built: deleted-secret.tar"

# --- Image 2: env leak + unnecessary package ---
TMPDIR2=$(mktemp -d)
cat > "$TMPDIR2/Dockerfile" <<'EOF'
FROM busybox
ENV DATABASE_URL=postgres://admin:password@db:5432/mydb
ENV SECRET_TOKEN=abc123xyz
RUN wget -q -O /dev/null http://example.com || true
RUN mkdir -p /app && echo "hello" > /app/msg.txt
EOF
docker build -t slimdock-test-env-leak "$TMPDIR2" -f "$TMPDIR2/Dockerfile"
docker save slimdock-test-env-leak -o "$OUT_DIR/env-leak.tar"
docker rmi slimdock-test-env-leak 2>/dev/null || true
rm -rf "$TMPDIR2"
echo "Built: env-leak.tar"

# --- Image 3: large layer from copy + chown ---
TMPDIR3=$(mktemp -d)
dd if=/dev/urandom of="$TMPDIR3/blob.bin" bs=1024 count=256 2>/dev/null
cat > "$TMPDIR3/Dockerfile" <<'EOF'
FROM scratch
COPY blob.bin /data/blob.bin
COPY empty.txt /data/
EOF
touch "$TMPDIR3/empty.txt"
docker build -t slimdock-test-large-layer "$TMPDIR3" -f "$TMPDIR3/Dockerfile"
docker save slimdock-test-large-layer -o "$OUT_DIR/large-layer.tar"
docker rmi slimdock-test-large-layer 2>/dev/null || true
rm -rf "$TMPDIR3"
echo "Built: large-layer.tar"

echo "All test images built in $OUT_DIR"
