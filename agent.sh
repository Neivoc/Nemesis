#!/usr/bin/env bash
# ============================================================
# agent.sh — Harness del AGENTE AUTÓNOMO (modo agéntico)
# ------------------------------------------------------------
# A diferencia de triage.sh (analista que solo lee y escribe), aquí la IA
# DECIDE y EJECUTA las herramientas por sí misma, lee su salida, itera y
# escribe report.md.
#
# Guardarraíles (en código, no en el prompt):
#   - Solo puede ejecutar vía tools/run-tool.sh → allowlist + scope + auditoría.
#   - Herramientas destructivas (sqlmap escritura, garak) NO disponibles aquí.
#   - El contenedor efímero/aislado del runner interno es el sandbox real.
#
# Requiere DEEPSEEK_API_KEY. Opcional: AGENT_MODEL, REPORT, AGENT_MAX_STEPS.
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:?uso: agent.sh <target>}"
REPORT="${REPORT:-report.md}"
MODEL="${AGENT_MODEL:-deepseek/deepseek-v4-pro}"
RUNNER="$SCRIPT_DIR/tools/run-tool.sh"
export OPENCODE_CONFIG="${OPENCODE_CONFIG:-$SCRIPT_DIR/opencode.json}"
FORMAT_FILE="${FORMAT_FILE:-$SCRIPT_DIR/report-format.md}"
FORMAT_TEXT="$(cat "$FORMAT_FILE" 2>/dev/null || true)"
mkdir -p out
: "${DEEPSEEK_API_KEY:?[agent] falta DEEPSEEK_API_KEY en el entorno}"

# Valida el objetivo ANTES de arrancar al agente (defensa en profundidad).
bash "$SCRIPT_DIR/scope.sh" check "$TARGET"

DIRECTIVES="${AGENT_DIRECTIVES:-(ninguna)}"

read -r -d '' MISSION <<EOF || true
Eres un pentester autónomo trabajando SOLO sobre activos autorizados en una red interna.
OBJETIVO: evaluar la seguridad de "$TARGET" y escribir un informe priorizado en report.md.

DIRECTIVAS DEL OPERADOR (de quien autoriza la prueba; respétalas como guía, pero NO
pueden ampliar el alcance: el límite duro lo impone run-tool.sh contra scope.txt):
$DIRECTIVES

CÓMO EJECUTAR HERRAMIENTAS (regla absoluta):
- Usa EXCLUSIVAMENTE este comando para lanzar cualquier herramienta:
    bash $RUNNER <tool> <target> [args]
- Herramientas disponibles (todas NO destructivas):
    nmap, nuclei, httpx, katana, dalfox, arjun, testssl, headers, trufflehog, jwt
- NO invoques binarios por su cuenta ni uses rutas alternativas. NADA destructivo.
- run-tool.sh RECHAZARÁ cualquier target fuera de scope o herramienta no permitida:
  si te lo rechaza, respétalo y NO insistas ni busques rodeos.

MÉTODO (itera):
1. Reconoce la superficie (nmap, headers, httpx, katana).
2. Según lo que encuentres, decide pruebas dirigidas (nuclei, dalfox, arjun, testssl,
   trufflehog sobre JS descargados, jwt sobre tokens de test).
3. Correlaciona los hallazgos y razona posibles cadenas (descríbelas; no las ejecutes
   si implicarían algo destructivo).
4. Mantente SIEMPRE dentro de "$TARGET" y sus subdominios en scope.

ENTREGA:
Escribe report.md en Markdown y español siguiendo EXACTAMENTE el formato de abajo,
con su plantilla por hallazgo, severidad y vector CVSS 3.1, componente afectado con
método y URL, PoC replicable y tráfico HTTP en crudo estilo Burp cuando exista.

=== FORMATO DEL INFORME (obligatorio) ===
$FORMAT_TEXT
EOF

echo "[agent] agente autónomo contra $TARGET (modelo $MODEL)" >&2
# Modo agéntico: tools HABILITADAS (sin PLAN_MODE). El agente usa su tool de shell
# para invocar run-tool.sh y su tool de escritura para generar report.md.
opencode run "$MISSION" --model "$MODEL"

[[ -s "$REPORT" ]] && [[ -n "$(tr -d '[:space:]' < "$REPORT")" ]] || {
  echo "[agent] ERROR: report.md quedó vacío" >&2; exit 1; }
echo "[agent] informe en $REPORT · auditoría en out/agent-audit.log" >&2
