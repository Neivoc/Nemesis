#!/usr/bin/env bash
# ============================================================
# run-tool.sh — ÚNICO punto por el que el agente autónomo ejecuta tools
# ------------------------------------------------------------
# Impone, en código (la IA NO puede saltárselo):
#   1) ALLOWLIST: solo herramientas aprobadas y NO destructivas.
#   2) SCOPE: el target debe casar con scope.txt (scope.sh).
#   3) AUDITORÍA: todo intento (permitido o denegado) se registra.
#
# Uso:  run-tool.sh <tool> <target> [args extra...]
# ============================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCOPE_SH="${SCOPE_SH:-$SCRIPT_DIR/../scope.sh}"
AUDIT="${AGENT_AUDIT:-out/agent-audit.log}"
mkdir -p "$(dirname "$AUDIT")"

TOOL="${1:-}"; shift || true
TARGET="${1:-}"; shift || true
[ -n "$TOOL" ] && [ -n "$TARGET" ] || { echo "uso: run-tool.sh <tool> <target> [args]" >&2; exit 2; }

ts() { date -Is; }

# 1) Allowlist — SOLO no destructivas. sqlmap(escritura)/garak NO están aquí a propósito.
case "$TOOL" in
  nmap|nuclei|httpx|katana|dalfox|arjun|testssl|trufflehog|jwt|headers) : ;;
  *) echo "[run-tool] DENEGADO: herramienta '$TOOL' no permitida" >&2
     echo "$(ts) DENY-TOOL tool=$TOOL target=$TARGET" >> "$AUDIT"; exit 3 ;;
esac

# 2) Scope — determinista; el agente NO decide el alcance (jwt/trufflehog operan sobre
#    datos locales, no sobre un host, así que no aplican scope de red).
case "$TOOL" in
  jwt|trufflehog) : ;;
  *) if ! bash "$SCOPE_SH" check "$TARGET" >/dev/null 2>&1; then
       echo "[run-tool] DENEGADO: '$TARGET' fuera de scope" >&2
       echo "$(ts) DENY-SCOPE tool=$TOOL target=$TARGET" >> "$AUDIT"; exit 3
     fi ;;
esac

# 3) Auditoría
echo "$(ts) RUN tool=$TOOL target=$TARGET args=$*" >> "$AUDIT"

# Extrae host y puerto (el target puede traer esquema/ruta/puerto). Puertos permitidos.
_hostport() {
  local x="${1#http://}"; x="${x#https://}"; x="${x%%/*}"
  if [[ "$x" == *:* ]]; then H="${x%%:*}"; P="${x##*:}"; else H="$x"; P=""; fi
}

# 4) Ejecutar (todo no destructivo)
case "$TOOL" in
  nmap)       _hostport "$TARGET"
              if [ -n "$P" ]; then exec nmap -sV -p "$P" "$@" "$H"; else exec nmap -sV "$@" "$H"; fi ;;
  nuclei)     exec nuclei -u "$TARGET" -severity medium,high,critical -jsonl "$@" ;;
  httpx)      exec httpx -u "$TARGET" "$@" ;;
  katana)     exec katana -u "$TARGET" -silent "$@" ;;
  dalfox)     exec dalfox url "$TARGET" "$@" ;;
  arjun)      exec arjun -u "$TARGET" "$@" ;;
  testssl)    _hostport "$TARGET"; exec testssl.sh --quiet --color 0 "$H:${P:-443}" "$@" ;;
  headers)    exec curl -skSIL --max-time 20 "$TARGET" "$@" ;;
  trufflehog) exec trufflehog filesystem "$TARGET" "$@" ;;   # target = ruta local
  jwt)        exec jwt_tool "$TARGET" "$@" ;;                 # target = token JWT
esac
