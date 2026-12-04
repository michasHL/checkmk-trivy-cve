#!/bin/sh
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
# Example: scan all currently running Docker container images with Trivy.
# Writes one sanitized <image-slug>.json per unique running image into OUT_DIR.
set -eu

TRIVY="${TRIVY:-trivy}"
OUT_DIR="${OUT_DIR:-/var/lib/trivy-cve}"
CACHE_DIR="${CACHE_DIR:-/var/cache/trivy}"

mkdir -p "$OUT_DIR" "$CACHE_DIR"

"$TRIVY" image --cache-dir "$CACHE_DIR" --download-db-only --disable-telemetry --skip-version-check -q

for img in $(docker ps --format '{{.Image}}' | sort -u); do
  slug=$(printf '%s' "$img" | tr '/:@' '___')
  if "$TRIVY" image \
    --cache-dir "$CACHE_DIR" \
    --skip-db-update \
    --disable-telemetry \
    --skip-version-check \
    --scanners vuln \
    --format json \
    -q \
    -o "$OUT_DIR/.${slug}.json" \
    "$img"; then
    mv -f "$OUT_DIR/.${slug}.json" "$OUT_DIR/${slug}.json"
  else
    echo "Trivy image scan failed for ${img}" >&2
    rm -f "$OUT_DIR/.${slug}.json"
  fi
done
