#!/usr/bin/env bash
# ============================================================
# intake.sh — INTERPRETE del encargo (llamada SEPARADA al modelo)
# ------------------------------------------------------------
# Lee el encargo del operador (texto libre) y produce una POLÍTICA que el muro duro
# (run-tool.sh) obedecerá. Es un paso PREVIO y AISLADO: NO ejecuta herramientas, solo
# clasifica. Su salida queda FIJADA antes de que arranque el agente ejecutor, así que
# el agente que ataca no puede cambiar sus propios límites (principio: el custodiado no
# sostiene su propia llave).
#
# Salida: out/policy.env  (AGENT_WEB_ONLY, AGENT_FORBID, AGENT_FOCUS)
#         out/policy.json (lo que devolvió el modelo, para trazabilidad)
#
# Robusto: si no hay API key, falla la llamada o el JSON es inválido -> FALLBACK por
# regex (nunca rompe el pipeline). El regex es la red, no el método principal.
# ============================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BRIEF="${1:-$(bash "$SCRIPT_DIR/scope.sh" directives 2>/dev/null)}"
OUT="${INTAKE_OUT:-out/policy.env}"
MODEL="${INTAKE_MODEL:-deepseek-chat}"
mkdir -p "$(dirname "$OUT")"

# --- Fallback por regex (misma heurística ampliada que traía agent.sh) ---
regex_webonly() {
  printf '%s' "$BRIEF" | grep -qiE 'web[ -]?only|solo web|chatbot|(no|sin|nada de|evita|omite|no uses|no hagas)[^.]*(nmap|escane|puerto|tls|infraestruct|fuzz|directorio)|(c[eé]ntr|enf[oó]c|enf[oó]qu|foco|focaliz|s[oó]lo|solo|[uú]nicamente|solamente)[^.]*(chat|chatbot|web|sitio|aplicaci|\bapp\b)'
}
write_fallback() {
  echo "[intake] usando FALLBACK por regex" >&2
  if regex_webonly; then
    printf 'AGENT_WEB_ONLY=1\nAGENT_FORBID="nmap testssl"\nAGENT_FOCUS=""\n' > "$OUT"
  else
    printf 'AGENT_WEB_ONLY=0\nAGENT_FORBID=""\nAGENT_FOCUS=""\n' > "$OUT"
  fi
}

# Sin dependencias o sin clave -> fallback
if ! command -v jq >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 || [ -z "${DEEPSEEK_API_KEY:-}" ]; then
  echo "[intake] falta jq/curl/DEEPSEEK_API_KEY; fallback regex" >&2
  write_fallback
  echo "== política (fallback) =="; cat "$OUT"; exit 0
fi

read -r -d '' SYS <<'EOF' || true
Eres un clasificador de encargos de pentest. Te paso el encargo del operador en texto
libre (español). Devuelve EXCLUSIVAMENTE un objeto JSON válido, sin texto adicional, con:
  "web_only":  true si el operador quiere centrarse en la aplicación web / un chatbot /
               la API, o pide omitir escaneo de infraestructura (nmap, puertos, TLS,
               fuzzing de directorios). false si pide explícitamente un escaneo completo
               de infraestructura.
  "forbid":    lista de herramientas a PROHIBIR, subconjunto de ["nmap","testssl"].
               Si web_only es true, incluye ambas.
  "focus":     frase corta con el objetivo prioritario (p.ej. "chatbot", "API de pagos",
               "" si no hay uno claro).
  "reasons":   lista corta de las frases del encargo en las que te basas.
Interpreta el SENTIDO, no palabras sueltas. Ante la duda, si menciona un chatbot o pedir
"centrarse" en la web/app, usa web_only=true.
EOF

REQ="$(jq -n --arg model "$MODEL" --arg sys "$SYS" --arg usr "$BRIEF" \
  '{model:$model, temperature:0, response_format:{type:"json_object"},
    messages:[{role:"system",content:$sys},{role:"user",content:$usr}]}')"

RESP="$(curl -s --max-time 45 https://api.deepseek.com/chat/completions \
  -H "Authorization: Bearer ${DEEPSEEK_API_KEY}" -H 'Content-Type: application/json' \
  -d "$REQ" 2>/dev/null || true)"

CONTENT="$(printf '%s' "$RESP" | jq -r '.choices[0].message.content // empty' 2>/dev/null || true)"
WEB="$(printf '%s' "$CONTENT" | jq -r '.web_only // empty' 2>/dev/null || true)"

if [ -z "$CONTENT" ] || { [ "$WEB" != "true" ] && [ "$WEB" != "false" ]; }; then
  echo "[intake] el modelo no devolvió JSON válido; fallback" >&2
  [ -n "$RESP" ] && echo "[intake] respuesta cruda: $(printf '%s' "$RESP" | head -c 300)" >&2
  write_fallback
  echo "== política (fallback) =="; cat "$OUT"; exit 0
fi

printf '%s' "$CONTENT" > out/policy.json 2>/dev/null || true

# Enforcement PREDECIBLE: solo dejamos prohibir herramientas de infraestructura conocidas.
FORBID="$(printf '%s' "$CONTENT" | jq -r '
  ((.forbid // []) | map(ascii_downcase) | map(select(. == "nmap" or . == "testssl"))) as $f
  | (if (.web_only == true) then (($f + ["nmap","testssl"]) | unique) else $f end)
  | join(" ")' 2>/dev/null || true)"
FOCUS="$(printf '%s' "$CONTENT" | jq -r '.focus // "" | tostring' 2>/dev/null || true)"

{
  echo "AGENT_WEB_ONLY=$([ "$WEB" = "true" ] && echo 1 || echo 0)"
  echo "AGENT_FORBID=\"${FORBID}\""
  echo "AGENT_FOCUS=\"${FOCUS}\""
} > "$OUT"

echo "== política (modelo: $MODEL) =="
cat "$OUT"
echo "== razones del modelo =="
printf '%s' "$CONTENT" | jq -r '.reasons // [] | .[]' 2>/dev/null | sed 's/^/ - /' || true
