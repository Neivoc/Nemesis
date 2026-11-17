#!/usr/bin/env bash
# ============================================================
# recon.sh — Harness de RECONOCIMIENTO Y ENUMERACIÓN (agéntico, reutilizable)
# ------------------------------------------------------------
# GENÉRICO: no es "el de VDP". Toma un dominio raíz (su alcance incluye el dominio y
# TODOS sus subdominios, que scope.sh permite) y produce una superficie RANKEADA por
# probabilidad de vuln, para que un pentest posterior ataque primero lo jugoso.
#
# Fases: descubrir subdominios -> liveness -> fingerprint -> contenido -> OSINT -> PRIORIZAR.
# NO explota: mapea y puntúa. El pentest es otra fase (agent.sh).
#
# Guardarraíles idénticos al pentest: herramientas SOLO vía tools/run-tool.sh (allowlist +
# scope + auditoría). El alcance lo impone scope.txt (dominio + subdominios + 'alcance:').
#
# Requiere DEEPSEEK_API_KEY. Opcional: AGENT_MODEL, REPORT (def recon.md), AGENT_DIRECTIVES,
#   AGENT_RECON_MODE (pasivo|estandar|ruidoso).
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:?uso: recon.sh <dominio-raiz>}"
REPORT="${REPORT:-recon.md}"
MODEL="${AGENT_MODEL:-deepseek/deepseek-v4-pro}"
RUNNER="$SCRIPT_DIR/tools/run-tool.sh"
export OPENCODE_CONFIG="${OPENCODE_CONFIG:-$SCRIPT_DIR/opencode.json}"
mkdir -p out
: "${DEEPSEEK_API_KEY:?[recon] falta DEEPSEEK_API_KEY en el entorno}"

# Valida el objetivo ANTES de arrancar (defensa en profundidad).
bash "$SCRIPT_DIR/scope.sh" check "$TARGET"

DIRECTIVES="${AGENT_DIRECTIVES:-$(bash "$SCRIPT_DIR/scope.sh" directives 2>/dev/null)}"
DIRECTIVES="${DIRECTIVES:-(ninguna)}"

# Política del intake (si existe): respeta AGENT_FORBID también en recon.
if [ -f out/policy.env ]; then . out/policy.env || true; fi
export AGENT_FORBID="${AGENT_FORBID:-}"
# Sesión autenticada (hand-off): si está, run-tool.sh la inyecta; se exporta para el subproceso.
export SCAN_AUTH_HEADER="${SCAN_AUTH_HEADER:-}"

# Perfil de agresividad: del entorno o detectado del encargo. Defecto: estándar.
MODE="${AGENT_RECON_MODE:-}"
if [ -z "$MODE" ]; then
  if printf '%s' "$DIRECTIVES" | grep -qiE 'pasiv|passive|stealth|sigilos|sin[ -]*toc|no[ -]*toqu'; then MODE=pasivo
  elif printf '%s' "$DIRECTIVES" | grep -qiE 'ruidos|agresiv|brute|fuerza[ -]*bruta|noisy'; then MODE=ruidoso
  else MODE=estandar; fi
fi

case "$MODE" in
  pasivo)
    TOOLS_LINE="crtsh, subfinder, wayback, trufflehog (sobre ./loot)"
    MODE_RULE="PERFIL PASIVO (OBLIGATORIO): SOLO descubrimiento pasivo. PROHIBIDO tocar los
hosts del objetivo: nada de httpx, katana, nuclei, headers ni http contra ellos. Enumera
subdominios (crtsh/subfinder) y URLs históricas (wayback), correlaciona con OSINT, y puntúa con
las SEÑALES QUE NO REQUIEREN TOCAR el host (sobre todo A: nombre del subdominio, y F: contexto)." ;;
  ruidoso)
    TOOLS_LINE="crtsh, subfinder (--recursive), dnsx (resolución Y brute con -w), dnsgen (permutaciones),
    wayback, httpx, katana, headers, wafw00f, nuclei, http, trufflehog"
    MODE_RULE="PERFIL RUIDOSO: enumeración COMPLETA Y PROFUNDA (multi-nivel) + sondeo activo. Aquí
SÍ debes llegar a 2º/3er nivel de subdominio con las TRES técnicas activas (ver módulo 1): brute DNS
con wordlist (dnsx -w seclists), permutaciones (dnsgen -> dnsx) y recursión sobre los subdominios
interesantes. FILTRA SIEMPRE el wildcard DNS antes de brute (si no, todo 'resuelve' y es basura).
Úsalo solo porque el encargo lo autoriza; sigue sin ser destructivo (no explotes, no borres, no floodees)." ;;
  *)
    MODE="estandar"
    TOOLS_LINE="crtsh, subfinder, dnsx, wayback, httpx, katana, headers, wafw00f, nuclei (ligero), http, trufflehog"
    MODE_RULE="PERFIL ESTÁNDAR (defecto): enumeración + sondeo LIGERO y no destructivo.
Sondea solo rutas clave (no cientos a ciegas), lee cuerpos de respuesta, no explotes." ;;
esac

# Guías de recon (módulos + scoring). Son el saber-hacer de esta fase.
GUIDES=""
for g in "$SCRIPT_DIR"/recon-skills/*.md; do
  [ -f "$g" ] && GUIDES+="$(printf '\n\n--- %s ---\n' "$(basename "$g")")$(cat "$g")"
done

read -r -d '' MISSION <<EOF || true
Eres un analista de RECONOCIMIENTO ofensivo trabajando SOLO sobre activos autorizados.
OBJETIVO: mapear la superficie de "$TARGET" (dominio raíz; su alcance incluye TODOS sus
subdominios en scope) y entregar una superficie RANKEADA por probabilidad de vulnerabilidad.
NO explotas nada: descubres, enumeras, puntúas y priorizas. El ataque es otra fase.

DIRECTIVAS DEL OPERADOR (guía; NO amplían el alcance, que lo impone run-tool.sh/scope.txt):
$DIRECTIVES

$MODE_RULE

CÓMO EJECUTAR HERRAMIENTAS (regla absoluta):
- Usa EXCLUSIVAMENTE: bash $RUNNER <tool> <target> [args]
- Herramientas disponibles para este perfil:
    $TOOLS_LINE
- subfinder/dnsx se INSTALAN bajo demanda si faltan (run-tool.sh): ÚSALOS, no los descartes.
  Solo si la instalación fallara, cae a 'crtsh' (subdominios) y 'httpx' directo (liveness).
- NO invoques binarios por tu cuenta: SIEMPRE vía run-tool.sh (scope + auditoría). run-tool.sh
  RECHAZARÁ targets fuera de scope o herramientas no permitidas; si te rechaza, respétalo.
- Guarda material en ./out o ./loot (NUNCA /tmp ni rutas absolutas; el sandbox las rechaza).

MÉTODO (sigue los módulos de la guía de abajo):
1. Descubre subdominios de "$TARGET" EN PROFUNDIDAD (multi-nivel: 2º, 3er nivel…), no solo el
   primer nivel. Encadena estas técnicas y VUELCA todo a ./out/subs.txt (dedup, minúsculas, sin '*.'):
   a. PASIVO (siempre): 'subfinder' Y 'crtsh' combinados (cada una halla lo que la otra no). crt.sh
      (%.dominio) ya devuelve multi-nivel si tiene cert; consérvalo.
   b. RECURSIÓN (siempre, barato): re-enumera los subdominios 2º-nivel INTERESANTES (api, dev, staging,
      test, admin, internal, corp, vpn, git, jenkins…) como si fueran raíz: 'subfinder --recursive' y/o
      'subfinder <sub-2º-nivel>' y 'crtsh <sub-2º-nivel>'. Así bajas a 3er nivel lo que está en fuentes.
   c. FEEDBACK del crawl/JS (siempre, gratis): extrae hostnames *.dominio que aparezcan en la salida de
      'katana' y en los bundles JS, y reinyéctalos a subs.txt (suelen ser hosts de API de 3er nivel).
   d. BRUTE DNS (SOLO perfil ruidoso): 'dnsx -d <dominio> -w <wordlist seclists> -wd <dominio>' para
      resolver palabra.dominio; repítelo contra los 2º-nivel interesantes para 3er nivel. SIEMPRE con
      filtrado de wildcard (-wd): si el dominio tiene comodín, sin filtrar TODO resuelve y es basura.
   e. PERMUTACIONES (SOLO ruidoso): genera variantes de los subs conocidos con 'dnsgen' (dev-api, api2,
      api-staging…) y RESUÉLVELAS con 'dnsx' (filtrando wildcard). Esto halla nombres que no están en
      ninguna fuente pasiva. Flujo: subs.txt -> dnsgen -> dnsx -> añade los que resuelven.
2. Liveness: quédate con los que responden (dnsx/httpx) -> ./out/live.txt. Anota CNAME
   (posible subdomain takeover) e IP. CLASIFICA scope: si un host RESPONDE por HTTP es accesible
   y PÚBLICO (objetivo válido). Si NO responde (muerto/filtrado) y además tiene naming de SISTEMA
   INTERNO (hosc, msfc, gsfc, jpl, ops, vpn, rsa, citrix, mgmt, idp, internal, intranet, corp) o
   resuelve a IP privada, NO lo trates como objetivo: márcalo aparte como "posible interno / fuera
   de scope — verificar autorización" (ver scoring.md). No intentes alcanzar sistemas internos.
3. Fingerprint: tecnología/servidor/título por host (httpx -tech-detect, headers, wafw00f).
4. Contenido: para los hosts prometedores, crawl ligero (katana), WAYBACK ('wayback "$TARGET"' ->
   URLs históricas: rutas, parámetros y subdominios DEPRECADOS que pueden seguir vivos; prueba con
   'http' cuáles aún responden — un endpoint viejo activo es oro) y sondeo de rutas clave
   (/login /admin /api /swagger /graphql /actuator /.git/ /.env). Interpreta los códigos.
5. OSINT: secretos en JS/descargas (trufflehog sobre ./loot).
6. PRIORIZA: puntúa CADA host 0-100 con el modelo de scoring (señales A-F), ordena por score
   desc, clasifica en alta/media/baja y JUSTIFICA por qué cada uno es prometedor.

LAS SEÑALES SON EL PISO, NO EL TECHO: si detectas algo sospechoso no listado, súmalo al score
y explícalo. Tu criterio experto es lo que prioriza bien.

=== GUÍAS DE RECON (módulos y scoring) ===
$GUIDES

ENTREGA (DOS ficheros, OBLIGATORIO, antes de terminar pase lo que pase):
1. out/recon.json — superficie rankeada, con el esquema EXACTO de scoring.md (clave "assets",
   objetos ordenados por "score" desc). Si no hay hosts vivos relevantes: {"assets":[]}.
2. $REPORT (Markdown, español) — resumen del alcance recorrido + una TABLA priorizada
   (Prioridad | Host | Score | Tecnología | Señales | Por qué) ordenada por score desc, y una
   breve recomendación de a qué apuntar primero en el pentest. Si no hallaste nada reseñable,
   dilo explícitamente (alcance enumerado + conclusión): es un resultado VÁLIDO.
Escribe AMBOS ficheros de forma incremental; terminar sin $REPORT es el único fallo inaceptable.
EOF

echo "[recon] reconocimiento contra $TARGET (perfil $MODE, modelo $MODEL)" >&2
opencode run "$MISSION" --model "$MODEL" --auto

# Fallback de recon.json: si el agente no lo dejó, escribe lista vacía (no rompe el pipeline).
if [ ! -s out/recon.json ]; then
  printf '{"assets":[]}\n' > out/recon.json
  echo "[recon] AVISO: recon.json vacío; escribí {\"assets\":[]}" >&2
fi

# Red de seguridad del informe (igual que agent.sh): nunca entregar vacío.
if [[ ! -s "$REPORT" ]] || [[ -z "$(tr -d '[:space:]' < "$REPORT")" ]]; then
  echo "[recon] AVISO: $REPORT vacío; generando informe parcial desde la auditoría" >&2
  {
    echo "# Recon PARCIAL (la corrida no completó el informe)"
    echo
    echo "**Dominio raíz:** $TARGET · **Perfil:** $MODE"
    echo
    echo "## Herramientas ejecutadas (auditoría)"
    echo '```'
    tail -n 120 out/agent-audit.log 2>/dev/null || echo "(sin auditoría)"
    echo '```'
    [ -s out/subs.txt ] && { echo; echo "## Subdominios descubiertos (out/subs.txt)"; echo '```'; head -n 100 out/subs.txt; echo '```'; }
  } > "$REPORT"
  exit 1
fi
echo "[recon] informe en $REPORT · ranking en out/recon.json · auditoría en out/agent-audit.log" >&2
