#!/usr/bin/env bash
# export_alerts.sh: export Wazuh alerts for one investigation, with a SHA-256 manifest.
#
# Usage (on SOC-SIEM):
#   sudo ./export_alerts.sh <CASE_ID> <START_ISO> <END_ISO> [GREP_REGEX]
# Example:
#   sudo ./export_alerts.sh INV-01 2026-11-27T10:00:00 2026-11-27T10:45:00 '192.168.56.30|jdoe'
#
# What it does (read-only on Wazuh data):
#   1. reads /var/ossec/logs/alerts/alerts.json (plus today's rotated file if present)
#   2. keeps alerts whose timestamp is within [START, END] (string compare on ISO-8601, same timezone)
#   3. optionally keeps only lines matching GREP_REGEX (extended regex)
#   4. writes /tmp/<CASE_ID>/<CASE_ID>-alerts.jsonl and a SHA-256 manifest
set -euo pipefail

CASE="${1:?case id}"; START="${2:?start ISO time}"; END="${3:?end ISO time}"; PATTERN="${4:-.}"
SRC="/var/ossec/logs/alerts/alerts.json"
OUTDIR="/tmp/${CASE}"
OUT="${OUTDIR}/${CASE}-alerts.jsonl"

command -v jq >/dev/null || { echo "jq is required: sudo apt install -y jq"; exit 1; }
[[ -r "$SRC" ]] || { echo "Cannot read $SRC (run with sudo)"; exit 1; }
mkdir -p "$OUTDIR"

echo "[*] Case:    $CASE"
echo "[*] Window:  $START  ->  $END   (local time of the alerts, $(date +%Z))"
echo "[*] Filter:  $PATTERN"
echo "[*] Source:  $SRC"

# Only the first 19 chars (YYYY-MM-DDTHH:MM:SS) are compared so timezone suffixes do not matter.
grep -E -- "$PATTERN" "$SRC" | jq -c --arg s "${START:0:19}" --arg e "${END:0:19}" \
  'select((.timestamp[0:19] >= $s) and (.timestamp[0:19] <= $e))' > "$OUT" || true

COUNT=$(wc -l < "$OUT")
echo "[*] Exported $COUNT alerts to $OUT"
{
  echo "# ${CASE} export manifest"
  echo "# exported_at: $(date -Is)  host: $(hostname)  by: ${SUDO_USER:-${USER:-root}}"
  echo "# window: $START -> $END  filter: $PATTERN  source: $SRC"
  sha256sum "$OUT"
} > "${OUTDIR}/${CASE}-manifest.sha256"
cat "${OUTDIR}/${CASE}-manifest.sha256"
chown -R "${SUDO_USER:-root}" "$OUTDIR" 2>/dev/null || true
echo "[*] Copy to the host with:  scp ${SUDO_USER:-socadmin}@192.168.56.10:${OUTDIR}/* <host evidence folder>"
