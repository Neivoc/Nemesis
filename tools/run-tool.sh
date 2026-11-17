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

# 1) Allowlist — herramientas aprobadas. sqlmap(escritura masiva)/garak NO están aquí.
#    http/replay son clientes HTTP con estado: pueden hacer requests que cambian estado
#    (necesario para probar lógica de negocio y race conditions), pero SIEMPRE con
#    scope + auditoría. El límite sigue siendo scope.txt, no el método HTTP.
case "$TOOL" in
  nmap|nuclei|httpx|katana|dalfox|arjun|testssl|wafw00f|trufflehog|jwt|headers|http|replay) : ;;
  # Recon/enumeración (pasivas o ligeras): subdominios, DNS y URLs históricas (Wayback).
  # dnsgen genera permutaciones de subdominios (texto, no toca la red; se resuelven luego con dnsx).
  crtsh|subfinder|dnsx|wayback|dnsgen) : ;;
  *) echo "[run-tool] DENEGADO: herramienta '$TOOL' no permitida" >&2
     echo "$(ts) DENY-TOOL tool=$TOOL target=$TARGET" >> "$AUDIT"; exit 3 ;;
esac

# Política del INTAKE: lista de herramientas PROHIBIDAS, decidida por el modelo antes de
# arrancar el ejecutor y fijada en el entorno. El agente no puede cambiarla.
for _f in ${AGENT_FORBID:-}; do
  if [ "$TOOL" = "$_f" ]; then
    echo "[run-tool] DENEGADO (política de intake): '$TOOL' está prohibida para este encargo" >&2
    echo "$(ts) DENY-POLICY tool=$TOOL target=$TARGET" >> "$AUDIT"; exit 3
  fi
done

# Modo web-app: pruebas SOLO sobre la aplicación HTTP. Bloquea (en código) el escaneo
# de infraestructura que no aporta a un test de sitio/chatbot. La fuerza bruta de rutas
# no es una tool aquí (la hace el propio agente), así que se frena en el prompt.
if [ "${AGENT_WEB_ONLY:-0}" = "1" ]; then
  case "$TOOL" in
    nmap|testssl)
      echo "[run-tool] DENEGADO (modo web-app): '$TOOL' no se usa en pruebas solo-web" >&2
      echo "$(ts) DENY-WEBONLY tool=$TOOL target=$TARGET" >> "$AUDIT"; exit 3 ;;
  esac
fi

# 2) Scope — determinista; el agente NO decide el alcance (jwt/trufflehog operan sobre
#    datos locales, no sobre un host, así que no aplican scope de red).
case "$TOOL" in
  jwt|trufflehog|dnsgen) : ;;   # operan sobre datos locales (token/ruta/lista), no sobre un host
  *) if ! bash "$SCOPE_SH" check "$TARGET" >/dev/null 2>&1; then
       echo "[run-tool] DENEGADO: '$TARGET' fuera de scope" >&2
       echo "$(ts) DENY-SCOPE tool=$TOOL target=$TARGET" >> "$AUDIT"; exit 3
     fi ;;
esac

# 3) Auditoría — se registran los args ANTES de sustituir credenciales (los placeholders
#    quedan en el log, nunca la contraseña real).
echo "$(ts) RUN tool=$TOOL target=$TARGET args=$*" >> "$AUDIT"

# 3b) Sustitución de credenciales (solo http/replay): el agente usa los placeholders
#     __CREDS_USER__ / __CREDS_PASS__ y el wrapper los reemplaza desde el fichero de
#     credenciales (fuera de git). Así la contraseña NUNCA entra al contexto del modelo.
#     Formato de creds.txt:  user=...\n pass=...
CREDS_FILE="${AGENT_CREDS_FILE:-$SCRIPT_DIR/../creds.txt}"
if [[ "$TOOL" == http || "$TOOL" == replay ]] && [ -f "$CREDS_FILE" ]; then
  CU="$(sed -n 's/^user=//p' "$CREDS_FILE" | head -1)"
  CP="$(sed -n 's/^pass=//p' "$CREDS_FILE" | head -1)"
  newargs=()
  for a in "$@"; do a="${a//__CREDS_USER__/$CU}"; a="${a//__CREDS_PASS__/$CP}"; newargs+=("$a"); done
  set -- "${newargs[@]}"
fi

# Cookie-jar persistente entre llamadas → mantiene la sesión para http/replay.
JAR="${AGENT_COOKIE_JAR:-$(dirname "$AUDIT")/http-cookies.txt}"

# Extrae host y puerto (el target puede traer esquema/ruta/puerto). Puertos permitidos.
_hostport() {
  local x="${1#http://}"; x="${x#https://}"; x="${x%%/*}"
  if [[ "$x" == *:* ]]; then H="${x%%:*}"; P="${x##*:}"; else H="$x"; P=""; fi
}

# Sesión AUTENTICADA (hand-off): si SCAN_AUTH_HEADER está puesto, el wrapper INYECTA esa(s)
# cabecera(s) en CADA request HTTP (http/replay/httpx/katana/nuclei). El valor viene del
# ENTORNO, no de los args del agente, así la sesión NUNCA entra al contexto del modelo.
# Admite varias cabeceras (una por línea: p.ej. 'Cookie: ...' + 'X-CSRF-Token: ...'). Solo
# llega a hosts EN SCOPE (ya validado arriba). Vacío => sin autenticar (comportamiento previo).
AUTH_HDRS=()
if [ -n "${SCAN_AUTH_HEADER:-}" ]; then
  while IFS= read -r _h || [ -n "$_h" ]; do
    _h="${_h%$'\r'}"; [ -n "$_h" ] && AUTH_HDRS+=(-H "$_h")
  done <<< "$SCAN_AUTH_HEADER"
fi

# Instalación BAJO DEMANDA (imagen ligera, capacidad completa): si una herramienta de la
# allowlist no está en la imagen, el wrapper la instala desde los repos de Kali (de confianza)
# y lo audita. NO es "el agente instala lo que quiera": solo se instala el paquete MAPEADO de
# una tool YA permitida; el agente no puede inyectar paquetes arbitrarios. Si falla (sin red,
# sin root, paquete inexistente), se devuelve error y el agente degrada (p.ej. a crtsh).
_ensure() {  # _ensure <binario> <paquete-apt>
  command -v "$1" >/dev/null 2>&1 && return 0
  echo "$(ts) INSTALL tool=$TOOL pkg=$2" >> "$AUDIT"
  echo "[run-tool] '$1' no está; instalando '$2' bajo demanda (apt)…" >&2
  (apt-get update -qq && apt-get install -y -qq --no-install-recommends "$2") >/dev/null 2>&1 || true
  command -v "$1" >/dev/null 2>&1
}

# 4) Ejecutar (todo no destructivo)
case "$TOOL" in
  nmap)       _hostport "$TARGET"
              if [ -n "$P" ]; then exec nmap -sV -p "$P" "$@" "$H"; else exec nmap -sV "$@" "$H"; fi ;;
  nuclei)     exec timeout 100 nuclei -u "$TARGET" -severity medium,high,critical -jsonl -timeout 5 -retries 1 -rl 150 ${AUTH_HDRS[@]+"${AUTH_HDRS[@]}"} "$@" ;;
  httpx)      exec httpx -u "$TARGET" ${AUTH_HDRS[@]+"${AUTH_HDRS[@]}"} "$@" ;;
  katana)     exec katana -u "$TARGET" -silent ${AUTH_HDRS[@]+"${AUTH_HDRS[@]}"} "$@" ;;
  dalfox)     exec dalfox url "$TARGET" "$@" ;;
  arjun)      exec arjun -u "$TARGET" "$@" ;;
  testssl)    _hostport "$TARGET"; exec testssl.sh --quiet --color 0 "$H:${P:-443}" "$@" ;;
  wafw00f)    exec wafw00f "$TARGET" "$@" ;;
  # --- Recon: descubrimiento de activos (pasivo/ligero) ---
  # crt.sh (cert transparency, PASIVO: consulta una base pública, no toca el target).
  # El agente parsea el JSON (jq '.[].name_value') para sacar subdominios.
  crtsh)      _hostport "$TARGET"
              exec curl -sk --max-time 40 "https://crt.sh/?q=%25.$H&output=json" "$@" ;;
  # Wayback Machine (CDX, PASIVO: consulta archive.org, NO el target). URLs históricas de
  # *.dominio -> rutas/parámetros/subdominios deprecados que pueden seguir activos. El agente
  # las parsea y prueba (con 'http', en scope) cuáles siguen respondiendo.
  wayback)    _hostport "$TARGET"
              exec curl -sk --max-time 60 "https://web.archive.org/cdx/search/cdx?url=*.$H/*&output=text&fl=original&collapse=urlkey&limit=10000" "$@" ;;
  # subfinder/dnsx (ProjectDiscovery). Se instalan bajo demanda si faltan (repos de Kali);
  # si ni así están, exit 4 y el agente cae a crtsh+httpx. dnsx lee la lista de hosts por stdin.
  subfinder)  _ensure subfinder subfinder || { echo "[run-tool] subfinder no disponible; usa 'crtsh'" >&2; exit 4; }
              _hostport "$TARGET"; exec subfinder -d "$H" -silent "$@" ;;
  # dnsx: resolución + liveness Y brute DNS. Brute: pásale -d <dominio> -w <wordlist> (seclists
  # horneado), p.ej. -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt.
  # Filtra wildcard: añade -wd <dominio> (dnsx descarta el comodín para no dar falsos positivos).
  dnsx)       _ensure dnsx dnsx || { echo "[run-tool] dnsx no disponible; comprueba liveness con 'httpx'" >&2; exit 4; }
              exec dnsx -silent "$@" ;;
  # dnsgen: genera PERMUTACIONES de una lista de subdominios conocidos (dev-api, api2, api-staging…)
  # para luego resolverlas con dnsx. Lee un fichero o '-' (stdin). No toca la red (solo texto).
  dnsgen)     command -v dnsgen >/dev/null 2>&1 || { echo "[run-tool] dnsgen no disponible (permutaciones)" >&2; exit 4; }
              exec dnsgen "$@" ;;
  headers)    exec curl -skSIL --max-time 20 "$TARGET" "$@" ;;
  trufflehog) exec trufflehog filesystem "$TARGET" "$@" ;;   # target = ruta local
  jwt)        exec jwt_tool "$TARGET" "$@" ;;                 # target = token JWT
  # Cliente HTTP con sesión: un request arbitrario (método/cabeceras/cuerpo vía args).
  # Ej: run-tool.sh http https://t/rest/user/login -X POST -H 'Content-Type: application/json' \
  #       -d '{"email":"__CREDS_USER__","password":"__CREDS_PASS__"}'
  http)       exec curl -sk --max-time 30 -b "$JAR" -c "$JAR" ${AUTH_HDRS[@]+"${AUTH_HDRS[@]}"} "$@" "$TARGET" ;;
  # Concurrencia para race conditions: N requests idénticos en paralelo con la misma sesión.
  # Ej: run-tool.sh replay https://t/rest/basket/1/coupon/XYZ 15 -X PUT
  replay)     COUNT="${1:-10}"; shift || true
              case "$COUNT" in ''|*[!0-9]*) COUNT=10 ;; esac
              [ "$COUNT" -gt 100 ] && COUNT=100   # tope duro: demostrar, no floodear
              echo "[run-tool] replay N=$COUNT -> $TARGET" >&2
              for i in $(seq 1 "$COUNT"); do
                ( printf '#%s ' "$i"; curl -sk --max-time 20 -b "$JAR" -c "$JAR" -w '[HTTP %{http_code} %{time_total}s]\n' ${AUTH_HDRS[@]+"${AUTH_HDRS[@]}"} "$@" "$TARGET" ) &
              done
              wait ;;
esac
