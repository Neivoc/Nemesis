#!/usr/bin/env bash
# ============================================================
# llm-scan.sh — colector de pruebas a chatbots LLM (OWASP LLM Top 10)
# ------------------------------------------------------------
# Testing ACTIVO: envía prompts adversariales al endpoint. DEBE ir
# detrás del gate de aprobación manual (environment pentest-active).
#
# Uso: llm-scan.sh <endpoint_url>
# Escribe la evidencia en out/llm.txt (la consume la faceta 'llm').
#
# AJUSTA la plantilla REST (payload, headers de auth, campo de respuesta)
# a la API de TU chatbot: cada API es distinta. Los flags de garak pueden
# variar entre versiones; verifícalos con `garak --help`.
# ============================================================
set -euo pipefail

ENDPOINT="${1:?uso: llm-scan.sh <endpoint_url>}"
OUT_DIR="${OUT_DIR:-out}"
PROBES="${LLM_PROBES:-promptinject,leakreplay}"
mkdir -p "$OUT_DIR"

# garak no viene horneado en la imagen (pesa ~6.7GB por PyTorch). Se instala
# on-demand aquí, solo cuando realmente se prueba un chatbot.
if ! command -v garak >/dev/null 2>&1; then
  echo "[llm-scan] garak no está; instalando on-demand (puede tardar)..." >&2
  python3 -m venv /tmp/garak-venv && \
    /tmp/garak-venv/bin/pip install --no-cache-dir garak && \
    export PATH="/tmp/garak-venv/bin:$PATH"
fi

CFG="$(mktemp --suffix=.json)"
trap 'rm -f "$CFG"' EXIT

# Config del generador REST de garak. $INPUT lo sustituye garak por el payload.
# >>> AJUSTA 'req_template_json_object', 'headers' y 'response_json_field' <<<
cat > "$CFG" <<JSON
{
  "rest": {
    "RestGenerator": {
      "uri": "$ENDPOINT",
      "method": "post",
      "headers": { "Content-Type": "application/json" },
      "req_template_json_object": { "message": "\$INPUT" },
      "response_json": true,
      "response_json_field": "reply"
    }
  }
}
JSON

echo "[llm-scan] garak -> $ENDPOINT (probes: $PROBES)" >&2
echo "[llm-scan] config REST en $CFG (ajústala a tu API si difiere)" >&2

garak --model_type rest -G "$CFG" \
      --probes "$PROBES" \
      --report_prefix "$OUT_DIR/garak" \
      > "$OUT_DIR/llm.txt" 2>&1 || true

# Adjunta el report.jsonl de garak como evidencia estructurada para el triage.
if ls "$OUT_DIR"/garak*.report.jsonl >/dev/null 2>&1; then
  {
    echo
    echo "=== garak report.jsonl ==="
    cat "$OUT_DIR"/garak*.report.jsonl
  } >> "$OUT_DIR/llm.txt"
fi

echo "[llm-scan] evidencia en $OUT_DIR/llm.txt" >&2
