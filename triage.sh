#!/usr/bin/env bash
# ============================================================
# CAPA 2 · Harness del agente de análisis (triage)
# ------------------------------------------------------------
# Vive en el REPO (no en la imagen). La imagen solo aporta herramientas.
#
# Patrón: fan-out de "subagentes" en PARALELO, uno por faceta.
# Cada subagente lee una skill (checklist) + sus datos de out/ y escribe
# un informe parcial en out/triage/<faceta>.md. Un SINTETIZADOR final
# junta los parciales en $REPORT.
#
# La IA NO ejecuta nada: OpenCode corre con PLAN_MODE (sin tools).
# El paralelismo es del harness (bash &/wait), no de la IA.
#
# Backend: SOLO DeepSeek (sin fallback). Requiere DEEPSEEK_API_KEY.
# Variables útiles:
#   TRIAGE_FACETS  limita las facetas (ej: "llm" o "servicios tls")
#   TRIAGE_MODEL   modelo (default deepseek/deepseek-chat)
#   REPORT         fichero de salida (default report.md)
# Falla (exit 1) si el informe final queda vacío.
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILLS_DIR="${SKILLS_DIR:-$SCRIPT_DIR/skills}"
OUT_DIR="${OUT_DIR:-out}"
TRIAGE_DIR="${TRIAGE_DIR:-$OUT_DIR/triage}"
REPORT="${REPORT:-report.md}"
MODEL="${TRIAGE_MODEL:-deepseek/deepseek-v4-pro}"
SYNTH_MODEL="${TRIAGE_SYNTH_MODEL:-$MODEL}"

mkdir -p "$TRIAGE_DIR"
: "${DEEPSEEK_API_KEY:?[triage] falta DEEPSEEK_API_KEY en el entorno}"
export OPENCODE_CONFIG="${OPENCODE_CONFIG:-$SCRIPT_DIR/opencode.json}"

# --- Definición de facetas: "faceta|skill|datos|modelo_opcional" ---
# El 4º campo (modelo) es opcional: si se omite, usa $MODEL. Así puedes dar
# un modelo distinto a una faceta concreta (p. ej. uno más barato para triage
# masivo y uno más potente para el sintetizador vía TRIAGE_SYNTH_MODEL).
# Añadir una faceta nueva = una línea aquí + su skill en skills/.
FACETS=(
  "servicios|servicios.md|$OUT_DIR/nmap.txt|"
  "cabeceras|cabeceras.md|$OUT_DIR/headers.txt|"
  "tls|tls.md|$OUT_DIR/tls.txt|"
  "nuclei|nuclei-owasp.md|$OUT_DIR/nuclei.jsonl|"
  "xss|xss.md|$OUT_DIR/xss.txt|"
  "jwt|jwt.md|$OUT_DIR/jwt.txt|"
  "secretos|secretos.md|$OUT_DIR/secrets.txt|"
  "api|api-owasp.md|$OUT_DIR/params.txt|"
  "llm|llm-owasp.md|$OUT_DIR/llm.txt|"
)

# --- Filtro opcional de facetas (TRIAGE_FACETS="llm" o "servicios tls") ---
if [[ -n "${TRIAGE_FACETS:-}" ]]; then
  want=" ${TRIAGE_FACETS//,/ } "
  sel=()
  for f in "${FACETS[@]}"; do
    [[ "$want" == *" ${f%%|*} "* ]] && sel+=("$f")
  done
  FACETS=("${sel[@]}")
fi

# --- Backend DeepSeek (sin tools: PLAN_MODE) ---
# $1 = prompt, $2 = fichero de salida
ds_run() {
  local prompt="$1" outfile="$2" model="${3:-$MODEL}"
  OPENCODE_EXPERIMENTAL_PLAN_MODE=1 \
    opencode run "$prompt" --model "$model" --output "$outfile"
}

nonempty() { [[ -s "$1" ]] && [[ -n "$(tr -d '[:space:]' < "$1")" ]]; }

# --- Un subagente por faceta ---
run_facet() {
  local name="$1" skill_file="$2" data_file="$3" fmodel="${4:-$MODEL}"
  local out_md="$TRIAGE_DIR/$name.md"
  local skill_path="$SKILLS_DIR/$skill_file"
  local t0=$SECONDS

  if [[ ! -f "$data_file" ]] || ! nonempty "$data_file"; then
    printf '# Faceta: %s\n\n_Sin datos (no se generó %s o está vacío)._\n' \
      "$name" "$data_file" > "$out_md"
    echo "[triage][$name] sin datos, se omite llamada al LLM" >&2
    return 0
  fi

  local skill_text data_text prompt
  skill_text="$(cat "$skill_path")"
  data_text="$(cat "$data_file")"

  read -r -d '' prompt <<EOF || true
Eres un analista de seguridad. Aplica EXCLUSIVAMENTE la siguiente checklist a los
datos proporcionados y produce un informe PARCIAL en Markdown para esta faceta.

REGLAS:
- NO ejecutes comandos ni sugieras que tú mismo lances herramientas.
- Trabaja solo sobre los datos de abajo; no inventes hallazgos.

=== CHECKLIST (skill: $skill_file) ===
$skill_text

=== DATOS ($data_file) ===
$data_text

=== FIN ===
Devuelve solo el informe parcial en Markdown, empezando por "## Faceta: $name".
EOF

  echo "[triage][$name] analizando $data_file (modelo $fmodel) ..." >&2
  if ds_run "$prompt" "$out_md" "$fmodel" && nonempty "$out_md"; then
    echo "[triage][$name] OK en $((SECONDS - t0))s -> $out_md" >&2
  else
    echo "[triage][$name] ERROR: el LLM no produjo salida" >&2
    return 1
  fi
}

# --- Fan-out en PARALELO ---
T_START=$SECONDS
echo "[triage] lanzando ${#FACETS[@]} subagentes en paralelo ..." >&2
declare -A PID2NAME=()
rc=0
for f in "${FACETS[@]}"; do
  IFS='|' read -r name skill data fmodel <<<"$f"
  run_facet "$name" "$skill" "$data" "$fmodel" &
  PID2NAME[$!]="$name"
done
for pid in "${!PID2NAME[@]}"; do
  if ! wait "$pid"; then
    echo "[triage] subagente '${PID2NAME[$pid]}' falló" >&2
    rc=1
  fi
done
echo "[triage] subagentes completados en $((SECONDS - T_START))s" >&2
[[ "$rc" -eq 0 ]] || { echo "[triage] ERROR: algún subagente falló" >&2; exit 1; }

# --- Sintetizador: junta los parciales en el informe final ---
PARTIALS="$(for p in "$TRIAGE_DIR"/*.md; do echo "----- $p -----"; cat "$p"; echo; done)"
FORMAT_FILE="${FORMAT_FILE:-$SCRIPT_DIR/report-format.md}"
FORMAT_TEXT="$(cat "$FORMAT_FILE" 2>/dev/null || true)"

read -r -d '' SYNTH_PROMPT <<EOF || true
Eres el analista jefe. Tienes varios informes PARCIALES por faceta (abajo).
Redacta el INFORME FINAL en Markdown (español), consolidado y priorizado.

REGLAS:
- NO ejecutes comandos ni sugieras que tú mismo lances herramientas.
- Usa solo lo que aparece en los parciales; no inventes. Deduplica hallazgos.
- Asigna a cada hallazgo su categoría OWASP (web Top 10 o LLM Top 10 según aplique).
- Sigue EXACTAMENTE el formato de informe de más abajo, con su plantilla por hallazgo,
  su severidad y vector CVSS 3.1, componente afectado con método y URL, PoC replicable
  y tráfico HTTP en crudo estilo Burp cuando exista.

=== FORMATO DEL INFORME (obligatorio) ===
$FORMAT_TEXT

=== INFORMES PARCIALES ===
$PARTIALS

=== FIN ===
Devuelve solo el informe final en Markdown.
EOF

echo "[triage] sintetizando informe final -> $REPORT" >&2
T_SYNTH=$SECONDS
: > "$REPORT"
if ds_run "$SYNTH_PROMPT" "$REPORT" "$SYNTH_MODEL" && nonempty "$REPORT"; then
  echo "[triage] informe final en $((SECONDS - T_SYNTH))s (total $((SECONDS - T_START))s) -> $REPORT" >&2
else
  echo "[triage] ERROR: $REPORT quedó vacío" >&2
  exit 1
fi
