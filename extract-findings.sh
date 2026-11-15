#!/usr/bin/env bash
# ============================================================
# extract-findings.sh — HALLAZGOS ESTRUCTURADOS a partir del informe
# ------------------------------------------------------------
# Paso POSTERIOR al agente: lee report.md (prosa) y produce out/findings.json, una
# lista estructurada con un ID por hallazgo. Es una llamada SEPARADA al modelo (igual
# que intake.sh): no vuelve a escanear, solo extrae y normaliza lo que ya está en el
# informe. Esto habilita luego acciones por hallazgo (verificar #N, escalar #N) desde
# el bot, y comparar corridas.
#
# Salida: out/findings.json  -> {"findings":[{id,titulo,severidad,owasp,componente,
#                                  metodo,url,evidencia,estado}]}
#         estado = "sin_verificar" (un paso de verificación lo cambiará después).
#
# Robusto: sin jq/curl/DEEPSEEK_API_KEY, informe vacío, o JSON inválido -> escribe
# {"findings":[]} y NO rompe el pipeline.
# ============================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT="${1:-report.md}"
OUT="${FINDINGS_OUT:-out/findings.json}"
MODEL="${FINDINGS_MODEL:-deepseek-chat}"
mkdir -p "$(dirname "$OUT")"

write_empty() { printf '{"findings":[]}\n' > "$OUT"; }

# Sin dependencias / sin clave / sin informe -> lista vacía (no es error).
if ! command -v jq >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 \
   || [ -z "${DEEPSEEK_API_KEY:-}" ] || [ ! -s "$REPORT" ]; then
  echo "[findings] sin jq/curl/clave o informe vacío; findings vacío" >&2
  write_empty
  echo "== findings (vacío) =="; cat "$OUT"; exit 0
fi

read -r -d '' SYS <<'EOF' || true
Eres un EXTRACTOR de hallazgos. Te paso un informe de pentest en Markdown (español).
Devuelve EXCLUSIVAMENTE un objeto JSON válido, sin texto adicional, con esta forma:
{"findings":[
  {"id":1,"titulo":"...","severidad":"Crítica|Alta|Media|Baja|Informativa",
   "owasp":"p.ej. A03:2021 / API1:2023","componente":"método + ruta afectada",
   "metodo":"GET|POST|...","url":"la URL del componente","evidencia":"1 frase que resume la prueba",
   "estado":"sin_verificar"}
]}
Reglas:
- Un objeto por vulnerabilidad real del informe, en el MISMO orden en que aparecen.
- id secuencial empezando en 1. estado SIEMPRE "sin_verificar".
- NO inventes nada que no esté en el informe. Si un campo no está, pon "".
- Si el informe no reporta vulnerabilidades, devuelve {"findings":[]}.
- No incluyas secciones de resumen ni limitaciones como hallazgos; solo vulnerabilidades.
EOF

# El informe puede ser grande: recortamos a un tamaño razonable para la extracción.
BODY="$(head -c 60000 "$REPORT")"

REQ="$(jq -n --arg model "$MODEL" --arg sys "$SYS" --arg usr "$BODY" \
  '{model:$model, temperature:0, response_format:{type:"json_object"},
    messages:[{role:"system",content:$sys},{role:"user",content:$usr}]}')"

RESP="$(curl -s --max-time 60 https://api.deepseek.com/chat/completions \
  -H "Authorization: Bearer ${DEEPSEEK_API_KEY}" -H 'Content-Type: application/json' \
  -d "$REQ" 2>/dev/null || true)"

CONTENT="$(printf '%s' "$RESP" | jq -r '.choices[0].message.content // empty' 2>/dev/null || true)"

# Validar que es JSON con .findings array; si no, vacío.
if [ -z "$CONTENT" ] || ! printf '%s' "$CONTENT" | jq -e '.findings | type == "array"' >/dev/null 2>&1; then
  echo "[findings] el modelo no devolvió JSON válido; findings vacío" >&2
  [ -n "$RESP" ] && echo "[findings] respuesta cruda: $(printf '%s' "$RESP" | head -c 200)" >&2
  write_empty
  echo "== findings (vacío) =="; cat "$OUT"; exit 0
fi

# Normaliza: re-numera ids 1..N y fuerza estado=sin_verificar (defensa).
printf '%s' "$CONTENT" | jq '{findings: (.findings | to_entries | map(.value + {id:(.key+1), estado:"sin_verificar"}))}' > "$OUT" 2>/dev/null || write_empty

N="$(jq '.findings | length' "$OUT" 2>/dev/null || echo 0)"
echo "== findings estructurados: $N =="
jq -r '.findings[] | "  #\(.id) [\(.severidad)] \(.titulo)"' "$OUT" 2>/dev/null || true
