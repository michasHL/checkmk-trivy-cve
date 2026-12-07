#!/bin/bash
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
# Example: Proxmox VE host + running LXC container thin-snapshot CVE scanner.
#
# Creates a temporary read-only LVM thin snapshot of each running LXC rootfs on
# local-lvm, scans it with `trivy rootfs`, cleans up the snapshot, and writes
# one <hostname>.json per target plus a pre-aggregated summary.json for fast
# Checkmk agent execution.
#
# Reports of running containers are kept when a snapshot or scan fails, so the
# per-target "Last scan" age in Checkmk shows the problem instead of the
# service disappearing. Only reports of stopped or deleted containers are
# removed. A running container on another storage is not scanned. Its old
# report is kept and will become stale, while a container without a report gets
# no service. A lock file keeps a second run from tearing down active snapshots.
set -uo pipefail

TRIVY="${TRIVY:-trivy}"
CACHE_DIR="${CACHE_DIR:-/var/cache/trivy}"
OUT_DIR="${OUT_DIR:-/var/lib/trivy-cve}"
MNT_DIR="${MNT_DIR:-/run/trivy-cve-scan}"
VG_NAME="${VG_NAME:-pve}"
STORAGE_NAME="${STORAGE_NAME:-local-lvm}"
HOST_SKIP_DIRS="${HOST_SKIP_DIRS:-/proc,/sys,/dev,/run,/tmp,/mnt,/var/lib/vz,/var/cache/trivy}"
PVE_LXC_CONF_DIR="${PVE_LXC_CONF_DIR:-/etc/pve/lxc}"
LOCK_FILE="${LOCK_FILE:-/run/trivy-cve-scan.lock}"

export LVM_SUPPRESS_FD_WARNINGS=1
COMMON=(--cache-dir "$CACHE_DIR" --skip-db-update --disable-telemetry --skip-version-check --scanners vuln --format json -q)

# Take the lock before cleanup, which unmounts and removes every cvescan-* snapshot.
exec 9>"$LOCK_FILE" || { echo "Cannot open lock file ${LOCK_FILE}" >&2; exit 1; }
if ! flock -n 9; then
  echo "Another Trivy CVE scan is already running (lock: ${LOCK_FILE}); exiting" >&2
  exit 1
fi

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
HOST_NAME="$(hostname -s)"
KEEP=("$HOST_NAME")

keep_report() {
  local keep
  for keep in "${KEEP[@]}"; do
    [ "$keep" = "$1" ] && return 0
  done
  return 1
}

scan_target() {
  local name=$1 path=$2 skip=${3:-}
  if "$TRIVY" rootfs "${COMMON[@]}" ${skip:+--skip-dirs "$skip"} -o "$OUT_DIR/.${name}.json" "$path"; then
    mv -f "$OUT_DIR/.${name}.json" "$OUT_DIR/${name}.json"
  else
    echo "Trivy scan of ${name} failed" >&2
    rm -f "$OUT_DIR/.${name}.json"
    rc=1
    return 1
  fi
}

# 1. Scan the Proxmox host itself
scan_target "$HOST_NAME" / "$HOST_SKIP_DIRS"

# 2. Scan each running LXC container via a temporary LVM thin snapshot
PRUNE=1
if ! PCT_LIST=$(pct list); then
  echo "pct list failed; keeping all existing reports" >&2
  CT_IDS=""
  PRUNE=0
  rc=1
else
  CT_IDS=$(printf '%s\n' "$PCT_LIST" | awk 'NR > 1 && $2 == "running" {print $1}')
fi
for id in $CT_IDS; do
  conf="${PVE_LXC_CONF_DIR}/${id}.conf"
  listed_name=$(awk -v id="$id" '$1 == id {print $NF; exit}' <<<"$PCT_LIST")
  if ! conf_text=$(cat -- "$conf" 2>/dev/null); then
    echo "CT ${id}${listed_name:+ (${listed_name})}: cannot read ${conf}; keeping all existing reports" >&2
    PRUNE=0
    rc=1
    continue
  fi

  name=$(awk -F': ' '/^\[/ {exit} /^hostname:/ {print $2; exit}' <<<"$conf_text")
  if [ -z "$name" ]; then
    name=$listed_name
  fi
  if [ -z "$name" ]; then
    echo "CT ${id}: hostname unavailable; keeping all existing reports" >&2
    PRUNE=0
    rc=1
    continue
  fi
  # Keep the last report of every running container, including unsupported storage.
  KEEP+=("$name")

  rootfs=$(awk -F': ' '/^\[/ {exit} /^rootfs: / {print $2; exit}' <<<"$conf_text")
  if [ -z "$rootfs" ]; then
    echo "CT ${id} (${name}): no rootfs entry in ${conf}; not scanned, previous report kept" >&2
    rc=1
    continue
  fi
  case "$rootfs" in
  "${STORAGE_NAME}:"*)
    lv=${rootfs#"${STORAGE_NAME}:"}
    lv=${lv%%,*}
    ;;
  *)
    echo "CT ${id} (${name}): root disk not on ${STORAGE_NAME}, not scanned; previous report kept and will go stale" >&2
    continue
    ;;
  esac
  if [ -z "$lv" ]; then
    echo "CT ${id} (${name}): root volume is empty in ${conf}; not scanned, previous report kept" >&2
    rc=1
    continue
  fi

  m="${MNT_DIR}/${id}"
  mkdir -p "$m"
  if lvcreate -qq -s -n "cvescan-${id}" "${VG_NAME}/${lv}" 2> >(grep -v 'Sum of all thin volume sizes' >&2) \
    && lvchange -qq -ay -Ky "${VG_NAME}/cvescan-${id}" \
    && mount -o ro,noload "/dev/${VG_NAME}/cvescan-${id}" "$m"; then
    scan_target "$name" "$m"
  else
    echo "CT ${id} (${name}): snapshot/mount failed" >&2
    rc=1
  fi
  mountpoint -q "$m" && umount "$m"
  rmdir "$m"
  lvs "${VG_NAME}/cvescan-${id}" >/dev/null 2>&1 && lvremove -qq -y "${VG_NAME}/cvescan-${id}"
done

# 3. Remove reports of containers that were stopped or deleted
if [ "$PRUNE" -eq 1 ]; then
  for f in "$OUT_DIR"/*.json; do
    [ -f "$f" ] || continue
    n=$(basename "$f" .json)
    [ "$n" = "summary" ] || keep_report "$n" || rm -f -- "$f"
  done
fi

# 4. Pre-aggregate summary.json for fast mk_trivy_cve execution
TRIVY_VER="$("$TRIVY" --version 2>/dev/null | awk '/^Version:/ {print $2; exit}')"
python3 "$(dirname "$0")/trivy_cve_summary.py" "$OUT_DIR" --json-out "$OUT_DIR/summary.json" --trivy-version "${TRIVY_VER:-}"

exit "$rc"
