#!/bin/bash
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
# Example: Proxmox VE host + running LXC container thin-snapshot CVE scanner.
#
# Creates a temporary read-only LVM thin snapshot of each running LXC rootfs on
# local-lvm, scans it with `trivy rootfs`, cleans up the snapshot, and writes
# one <hostname>.json per target plus a pre-aggregated summary.json for fast
# Checkmk agent execution.
set -uo pipefail

TRIVY="${TRIVY:-trivy}"
CACHE_DIR="${CACHE_DIR:-/var/cache/trivy}"
OUT_DIR="${OUT_DIR:-/var/lib/trivy-cve}"
MNT_DIR="${MNT_DIR:-/run/trivy-cve-scan}"
VG_NAME="${VG_NAME:-pve}"
STORAGE_NAME="${STORAGE_NAME:-local-lvm}"
HOST_SKIP_DIRS="${HOST_SKIP_DIRS:-/proc,/sys,/dev,/run,/tmp,/mnt,/var/lib/vz,/var/cache/trivy}"

export LVM_SUPPRESS_FD_WARNINGS=1
COMMON=(--cache-dir "$CACHE_DIR" --skip-db-update --disable-telemetry --skip-version-check --scanners vuln --format json -q)

mkdir -p "$OUT_DIR" "$MNT_DIR"

cleanup() {
  for m in "$MNT_DIR"/*; do
    [ -d "$m" ] || continue
    mountpoint -q "$m" && umount "$m"
    rmdir "$m"
  done
  for lv in $(lvs --noheadings -o lv_name "$VG_NAME" 2>/dev/null | awk '$1 ~ /^cvescan-/'); do
    lvremove -qq -y "${VG_NAME}/${lv}"
  done
}
trap cleanup EXIT
cleanup

if ! "$TRIVY" rootfs --cache-dir "$CACHE_DIR" --download-db-only --disable-telemetry --skip-version-check -q; then
  echo "Trivy vulnerability DB update failed; keeping previous results" >&2
  exit 1
fi

rc=0
SCANNED=()

scan_target() {
  local name=$1 path=$2 skip=${3:-}
  if "$TRIVY" rootfs "${COMMON[@]}" ${skip:+--skip-dirs "$skip"} -o "$OUT_DIR/.${name}.json" "$path"; then
    mv -f "$OUT_DIR/.${name}.json" "$OUT_DIR/${name}.json"
  else
    echo "Trivy scan of ${name} failed" >&2
    rm -f "$OUT_DIR/.${name}.json"
    rc=1
  fi
}

# 1. Scan the Proxmox host itself
scan_target "$(hostname -s)" / "$HOST_SKIP_DIRS"

# 2. Scan each running LXC container via a temporary LVM thin snapshot
for id in $(pct list | awk 'NR > 1 && $2 == "running" {print $1}'); do
  conf="/etc/pve/lxc/${id}.conf"
  name=$(awk -F': ' '/^\[/ {exit} /^hostname:/ {print $2; exit}' "$conf")
  lv=$(awk -v st="${STORAGE_NAME}:" '/^\[/ {exit} $0 ~ "^rootfs: " st {sub("^rootfs: " st, ""); sub(/,.*/, ""); print; exit}' "$conf")
  if [ -z "$lv" ]; then
    echo "CT ${id}: root disk not on ${STORAGE_NAME}, skipped" >&2
    continue
  fi

  m="${MNT_DIR}/${id}"
  mkdir -p "$m"
  if lvcreate -qq -s -n "cvescan-${id}" "${VG_NAME}/${lv}" 2> >(grep -v 'Sum of all thin volume sizes' >&2) \
    && lvchange -qq -ay -Ky "${VG_NAME}/cvescan-${id}" \
    && mount -o ro,noload "/dev/${VG_NAME}/cvescan-${id}" "$m"; then
    scan_target "$name" "$m" && SCANNED+=("$name")
  else
    echo "CT ${id} (${name}): snapshot/mount failed" >&2
    rc=1
  fi
  mountpoint -q "$m" && umount "$m"
  rmdir "$m"
  lvs "${VG_NAME}/cvescan-${id}" >/dev/null 2>&1 && lvremove -qq -y "${VG_NAME}/cvescan-${id}"
done

# 3. Remove stale reports for containers that were stopped or deleted
for f in "$OUT_DIR"/*.json; do
  [ -f "$f" ] || continue
  n=$(basename "$f" .json)
  [ "$n" = "summary" ] || [ "$n" = "$(hostname -s)" ] || printf "%s\n" "${SCANNED[@]}" | grep -qx "$n" || rm -f "$f"
done

# 4. Pre-aggregate summary.json for fast mk_trivy_cve execution
TRIVY_VER="$("$TRIVY" --version 2>/dev/null | awk '/^Version:/ {print $2; exit}')"
python3 "$(dirname "$0")/trivy_cve_summary.py" "$OUT_DIR" --json-out "$OUT_DIR/summary.json" --trivy-version "${TRIVY_VER:-}"

exit "$rc"
