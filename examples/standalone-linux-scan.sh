#!/bin/sh
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
# Example: daily Trivy rootfs scan for a standalone Linux host.
# Run via cron or a systemd timer; mk_trivy_cve picks up /var/lib/trivy-cve/<hostname>.json.
set -eu

TRIVY="${TRIVY:-trivy}"
OUT_DIR="${OUT_DIR:-/var/lib/trivy-cve}"
CACHE_DIR="${CACHE_DIR:-/var/cache/trivy}"
HOST_NAME="$(hostname -s)"

mkdir -p "$OUT_DIR" "$CACHE_DIR"

# Update the Trivy vulnerability DB once, then scan / into a temporary file and atomically replace.
"$TRIVY" rootfs \
  --cache-dir "$CACHE_DIR" \
  --scanners vuln \
  --skip-dirs /proc,/sys,/dev,/run,/tmp,/var/cache/trivy \
  --format json \
  -q \
  -o "$OUT_DIR/.${HOST_NAME}.json" \
  /

mv -f "$OUT_DIR/.${HOST_NAME}.json" "$OUT_DIR/${HOST_NAME}.json"
