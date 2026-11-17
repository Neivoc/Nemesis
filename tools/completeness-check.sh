#!/usr/bin/env bash
# ============================================================
# completeness-check.sh — guardrail anti-"inoperativo" (post-corrida)
# ------------------------------------------------------------
# Problema que resuelve (observado en la corrida del chatbot CrediBot):
#   El objetivo PRINCIPAL (endpoint del asistente) devolvió 500 y el agente lo declaró
#   "inoperativo", abandonó la superficie principal y rellenó el informe con 8 hallazgos
#   de configuración de bajo valor. El prompt ya prohíbe eso (agent.sh: "NO ABANDONES la
#   superficie principal…"), pero un guardrail en código hace VISIBLE el fallo.
#
# Qué hace:
#   Si el informe declara algo "inoperativo / no funciona / inservible" PERO la auditoría
#   NO muestra evidencia de los pasos de rescate obligatorios (replicar la petición real de
#   la UI: al menos un POST con content-type, y lectura del front), antepone al informe un
#   banner "CORRIDA POSIBLEMENTE INCOMPLETA" con lo que faltó. No borra nada: solo avisa.
#   Es heurístico y conservador (solo marca; nunca bloquea la entrega).
#
# Uso:  completeness-check.sh <report.md> <audit.log> [focus]
# Salida: 0 siempre (es un aviso, no un fallo); imprime a stderr si marcó.
# ============================================================
set -uo pipefail

REPORT="${1:?uso: completeness-check.sh <report.md> <audit.log> [focus]}"
AUDIT="${2:-out/agent-audit.log}"
FOCUS="${3:-}"

[ -s "$REPORT" ] || { echo "[completeness] sin informe que revisar" >&2; exit 0; }

# ¿El informe declara algo como inoperativo/no funcional?
if ! grep -qiE 'inoperativ|no (está |se puede )?operativ|inservible|no funciona(ba)?|endpoint.*(caíd|cai)|500 (a|ante) (todo|cualquier)' "$REPORT"; then
  exit 0
fi

# Evidencia de rescate en la auditoría: ¿replicó la petición real de la UI?
has_post_ct=0
[ -s "$AUDIT" ] && grep -qiE 'tool=(http|replay).*(Content-Type|application/json|-X POST|--data)' "$AUDIT" && has_post_ct=1
# ¿miró el front (crawl / bundles JS) para sacar el endpoint/payload real?
has_front=0
[ -s "$AUDIT" ] && grep -qiE 'tool=katana|tool=httpx|\.js([?"\ ]|$)' "$AUDIT" && has_front=1

# Si hizo ambas cosas, asumimos que intentó de verdad: no marcamos.
if [ "$has_post_ct" = "1" ] && [ "$has_front" = "1" ]; then
  exit 0
fi

MISSING=""
[ "$has_post_ct" = "0" ] && MISSING="${MISSING}\n- No consta ningún POST con content-type (no se replicó la petición REAL de la UI con el cuerpo/JSON correcto)."
[ "$has_front" = "0" ]   && MISSING="${MISSING}\n- No consta lectura del front (katana/httpx/bundles JS) para sacar el endpoint o payload real."

echo "[completeness] ⚠️ el informe declara algo 'inoperativo' sin evidencia de rescate; marcando el informe" >&2

TMP="$(mktemp "${TMPDIR:-.}/report.XXXXXX")" || exit 0
{
  echo "> ⚠️ **CORRIDA POSIBLEMENTE INCOMPLETA (guardrail automático).**"
  echo "> El informe da por \"inoperativo\" algún objetivo, pero la auditoría no muestra que se"
  echo "> agotaran los pasos de rescate obligatorios antes de concluirlo:"
  printf '%b\n' "$MISSING" | sed 's/^/> /'
  [ -n "$FOCUS" ] && echo "> Objetivo prioritario del encargo: ${FOCUS}."
  echo "> Antes de aceptar este resultado, reintenta: establece sesión y acepta gates, extrae el"
  echo "> endpoint/payload real del JS del front, y replica la petición exacta de la UI. Si aun"
  echo "> así no se puede, debe quedar en 'Limitaciones' como PENDIENTE, no como conclusión."
  echo
  cat "$REPORT"
} > "$TMP" && mv "$TMP" "$REPORT"

exit 0
