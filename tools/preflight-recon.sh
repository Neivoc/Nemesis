#!/usr/bin/env bash
# ============================================================
# preflight-recon.sh — RECON PREVIO determinista y EN PARALELO
# ------------------------------------------------------------
# Problema que resuelve (observado en corridas reales):
#   - El recon quedaba a criterio del modelo y se ejecutaba TARDE (p.ej. nmap/katana
#     DESPUÉS de explotar) o no se ejecutaba. Herramientas de alto valor como 'arjun'
#     (descubrimiento de parámetros) NUNCA se disparaban: el agente adivinaba params
#     leyendo el HTML, lo que falla en targets menos transparentes.
#
# Qué hace:
#   Dispara, ANTES de que el agente razone y EN PARALELO (fondo + wait), la batería de
#   recon barata y de alto valor, SIEMPRE vía run-tool.sh (allowlist + scope + auditoría):
#     fingerprint (httpx/headers), defensa (wafw00f), crawl (katana), DESCUBRIMIENTO DE
#     PARÁMETROS (arjun sobre el target + endpoints dinámicos hallados), nuclei ligero,
#     y un chequeo de .git/ expuesto. Deja un DIGEST compacto en out/recon-preflight.md
#     que agent.sh inyecta al prompt para que el agente ARRANQUE con la superficie mapeada
#     y gaste su presupuesto en las pruebas con criterio, no en recon ritual.
#
#   NO explota ni cambia estado. Respeta el modo web-only (run-tool.sh bloquea nmap/testssl).
#   Es determinista: no depende de que el modelo "decida" hacer recon.
#
# Uso:  preflight-recon.sh <target>
# Env:  AGENT_WEB_ONLY, PREFLIGHT_OUTDIR (def out/preflight), PREFLIGHT_DIGEST
#       (def out/recon-preflight.md), PREFLIGHT_ARJUN_MAX (def 5 endpoints).
# ============================================================
# OJO: sin 'set -e' a propósito: una tool que falle (no instalada, timeout) NO debe
# abortar el recon; se captura su salida y se sigue. El wrapper ya audita cada intento.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNNER="$SCRIPT_DIR/run-tool.sh"
TARGET="${1:?uso: preflight-recon.sh <target>}"
OUTDIR="${PREFLIGHT_OUTDIR:-out/preflight}"
DIGEST="${PREFLIGHT_DIGEST:-out/recon-preflight.md}"
WEB_ONLY="${AGENT_WEB_ONLY:-0}"
ARJUN_MAX="${PREFLIGHT_ARJUN_MAX:-5}"
mkdir -p "$OUTDIR" ./loot

# run <timeout-seg> <tool> <target> [args...] — una tool vía el wrapper, acotada en tiempo.
run() { local t="$1"; shift; timeout "$t" bash "$RUNNER" "$@"; }

# Origen (esquema+host+puerto) para herramientas que piden host, y para componer rutas.
ORIGIN="$(printf '%s' "$TARGET" | sed -E 's#^(https?://[^/]+).*#\1#')"
[ -n "$ORIGIN" ] || ORIGIN="$TARGET"

echo "[preflight] recon paralelo contra $TARGET (web_only=$WEB_ONLY)" >&2

# --- Ronda 1 (paralela): fingerprint + defensa + crawl + (nmap ligero si no es web-only) ---
( run 25  headers "$TARGET"                                          >"$OUTDIR/headers.txt" 2>&1 ) &
( run 45  httpx   "$TARGET" -title -tech-detect -status-code -silent >"$OUTDIR/httpx.txt"   2>&1 ) &
( run 30  wafw00f "$TARGET"                                          >"$OUTDIR/wafw00f.txt" 2>&1 ) &
( run 90  katana  "$TARGET" -jc -d 2                                 >"$OUTDIR/katana.txt"  2>&1 ) &
( run 15  http    "$ORIGIN/.git/HEAD" -o "$OUTDIR/git-head.txt" -w '[HTTP %{http_code}]'     >"$OUTDIR/git.txt" 2>&1 ) &
if [ "$WEB_ONLY" != "1" ]; then
  ( run 70 nmap "$ORIGIN" -Pn --top-ports 50 -T4                     >"$OUTDIR/nmap.txt"    2>&1 ) &
fi
wait

# --- Descubrimiento de PARÁMETROS (arjun) sobre target base + endpoints dinámicos del crawl ---
# De las URLs que katana encontró, prioriza las que parecen tomar entrada (query, .php/.jsp/.aspx,
# /api/, formularios), normaliza (quita query), dedup, y limita el número para no eternizarse.
: > "$OUTDIR/dynamic.txt"
if [ -s "$OUTDIR/katana.txt" ]; then
  grep -aEi '\?|\.php([?/]|$)|\.aspx|\.jsp|/api/|/rest/|/graphql|=' "$OUTDIR/katana.txt" 2>/dev/null \
    | sed -E 's/\?.*$//' | sort -u | head -n "$ARJUN_MAX" >> "$OUTDIR/dynamic.txt" || true
fi
printf '%s\n' "$TARGET" >> "$OUTDIR/dynamic.txt"
sort -u "$OUTDIR/dynamic.txt" -o "$OUTDIR/dynamic.txt"

: > "$OUTDIR/params.txt"
while IFS= read -r u; do
  [ -n "$u" ] || continue
  ( { echo "### $u"; run 90 arjun "$u"; echo; } >>"$OUTDIR/params.txt" 2>&1 ) &
done < "$OUTDIR/dynamic.txt"
wait

# --- nuclei ligero (plantillas conocidas; no bloquea nada, ya corrió todo lo demás) ---
( run 110 nuclei "$TARGET" >"$OUTDIR/nuclei.txt" 2>&1 ) &
wait

# --- DIGEST compacto para inyectar al prompt (acotado en tamaño por sección) ---
sec() {  # sec <título> <fichero> <nlineas>
  local title="$1" file="$2" n="${3:-25}"
  printf '\n## %s\n' "$title"
  if [ -s "$file" ]; then printf '```\n'; head -n "$n" "$file"; printf '\n```\n'
  else printf '_(sin salida / no disponible)_\n'; fi
}

GIT_STATUS="(sin respuesta)"
grep -q 'HTTP 200' "$OUTDIR/git.txt" 2>/dev/null && GIT_STATUS="⚠️ /.git/ RESPONDE 200 — descárgalo y reconstruye (fuente + secretos); corre trufflehog sobre ./loot"

{
  echo "# Recon previo (determinista, ejecutado en paralelo ANTES del agente)"
  echo
  echo "**Target:** $TARGET · **Origen:** $ORIGIN · **web_only:** $WEB_ONLY"
  echo
  echo "Esta batería YA se ejecutó por ti vía run-tool.sh (scope + auditoría). **NO repitas"
  echo "el recon de superficie**: parte de aquí y ve directo a las pruebas con criterio."
  echo
  echo "## .git/ expuesto"
  echo "$GIT_STATUS"
  sec "Parámetros descubiertos (arjun)" "$OUTDIR/params.txt" 40
  sec "Endpoints sondeados para parámetros" "$OUTDIR/dynamic.txt" 20
  sec "Fingerprint (httpx: título / tecnología / estado)" "$OUTDIR/httpx.txt" 15
  sec "Cabeceras (headers)" "$OUTDIR/headers.txt" 30
  sec "Defensa / WAF (wafw00f)" "$OUTDIR/wafw00f.txt" 15
  sec "Superficie / URLs (katana)" "$OUTDIR/katana.txt" 40
  sec "nuclei (medium+; plantillas conocidas)" "$OUTDIR/nuclei.txt" 30
  [ "$WEB_ONLY" != "1" ] && sec "Puertos/servicios (nmap top-50)" "$OUTDIR/nmap.txt" 25
  echo
  echo "> Nota: esto es un PISO. Si un parámetro o ruta de arriba pinta, pruébalo a fondo."
  echo "> Si wafw00f detectó un WAF, ejercita las técnicas de xss-waf.md / bypass-403-404.md"
  echo "> ANTES de dar una barrera por infranqueable (ver 'Limitaciones' solo como último recurso)."
} > "$DIGEST"

echo "[preflight] digest en $DIGEST (artefactos en $OUTDIR/)" >&2
