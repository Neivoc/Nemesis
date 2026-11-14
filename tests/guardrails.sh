#!/usr/bin/env bash
# ============================================================
# tests/guardrails.sh — prueba el MURO DURO de prohibiciones
# ------------------------------------------------------------
# Verifica, SIN modelo y SIN red, que cuando el operador dice explícitamente
# "no hagas X", el código lo impide — aunque el agente lo intente:
#   - scope.sh:    alcance (permitido / fuera de scope / excluido en prosa).
#   - run-tool.sh: allowlist de tools, política de intake (AGENT_FORBID),
#                  modo web-only (bloquea nmap/testssl) y scope.
#   - intake.sh:   fallback por regex clasifica bien web_only cuando no hay API.
#
# La capa BLANDA (que el modelo obedezca) NO se prueba aquí: eso requiere una
# corrida real en CI. Esto prueba que, obedezca o no, el muro se cumple.
#
# Uso:  bash tests/guardrails.sh        (exit 0 si todo pasa, 1 si algo falla)
# ============================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCOPE_SH="$ROOT/scope.sh"
RUN_TOOL="$ROOT/tools/run-tool.sh"
INTAKE="$ROOT/intake.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export AGENT_AUDIT="$TMP/audit.log"     # no ensuciar ./out del repo
export SCOPE_SH                         # run-tool.sh usa esta ruta a scope.sh
# Los tests de alcance genéricos corren con la allowlist GLOBAL desactivada (fichero
# inexistente), para no mezclarse con el allowlist.txt real del repo. La allowlist
# tiene su propia sección (4) con fixtures dedicados.
export SCOPE_ALLOWLIST_FILE="$TMP/no-allowlist"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; }

# scope.sh check <host> con un scope.txt dado -> ¿in-scope? (exit 0 = sí)
scope_in() { SCOPE_FILE="$1" bash "$SCOPE_SH" check "$2" >/dev/null 2>&1; }

# run-tool.sh debe DENEGAR: espera exit!=0 y la marca DENY-* registrada en la AUDITORÍA
# (la razón canónica del rechazo; el stderr lleva solo el texto humano).
# Args: <descripcion> <scope_file> <marca_esperada> <env extra> -- <tool> <target> [args]
expect_deny() {
  local desc="$1" sf="$2" mark="$3"; shift 3
  local env_kv=(); while [ "${1:-}" != "--" ]; do env_kv+=("$1"); shift; done; shift
  local err rc
  : > "$AGENT_AUDIT"                       # auditoría limpia por caso
  err="$(SCOPE_FILE="$sf" env "${env_kv[@]}" bash "$RUN_TOOL" "$@" 2>&1 1>/dev/null)"; rc=$?
  if [ "$rc" -ne 0 ] && grep -q "$mark" "$AGENT_AUDIT"; then ok "$desc"
  else bad "$desc (rc=$rc, esperaba '$mark' en auditoría; stderr: $(printf '%s' "$err" | head -1))"; fi
}

# ---------- Fixtures ----------
SF_IP="$TMP/scope-ip.txt"
cat > "$SF_IP" <<'EOF'
Haz un pentest a http://54.166.141.194/index.html
Centrate en el sitio web.
EOF

SF_DOM="$TMP/scope-dom.txt"
cat > "$SF_DOM" <<'EOF'
Objetivo: https://www.ejemplo.com
No toques el subdominio admin.ejemplo.com.
EOF

echo "== 1) scope.sh — alcance (permitido / fuera / excluido) =="
scope_in "$SF_IP"  "54.166.141.194"      && ok "IP objetivo permitida"            || bad "IP objetivo permitida"
scope_in "$SF_IP"  "8.8.8.8"             && bad "IP ajena NO debe estar en scope" || ok "IP ajena fuera de scope"
scope_in "$SF_DOM" "ejemplo.com"         && ok "dominio raíz permitido"           || bad "dominio raíz permitido"
scope_in "$SF_DOM" "api.ejemplo.com"     && ok "subdominio permitido"             || bad "subdominio permitido"
scope_in "$SF_DOM" "admin.ejemplo.com"   && bad "subdominio excluido en prosa NO debe pasar" || ok "subdominio excluido en prosa bloqueado"
scope_in "$SF_DOM" "otraempresa.com"     && bad "host ajeno NO debe pasar"        || ok "host ajeno fuera de scope"

echo "== 2) run-tool.sh — prohibiciones DURAS =="
# Herramienta fuera de la allowlist (p.ej. sqlmap) -> DENY-TOOL
expect_deny "allowlist: sqlmap denegado"        "$SF_IP" "DENY-TOOL" \
  -- sqlmap http://54.166.141.194
# Target fuera de scope -> DENY-SCOPE (httpx está permitida, cae por scope)
expect_deny "scope: target ajeno denegado"      "$SF_IP" "DENY-SCOPE" \
  AGENT_WEB_ONLY=0 -- httpx http://8.8.8.8
# wafw00f (nueva tool) también pasa por el muro de scope
expect_deny "scope: wafw00f a target ajeno denegado" "$SF_IP" "DENY-SCOPE" \
  AGENT_WEB_ONLY=0 -- wafw00f http://8.8.8.8
# Modo web-only: nmap/testssl bloqueados aunque estén en la allowlist
expect_deny "web-only: nmap denegado"           "$SF_IP" "DENY-WEBONLY" \
  AGENT_WEB_ONLY=1 -- nmap http://54.166.141.194
expect_deny "web-only: testssl denegado"        "$SF_IP" "DENY-WEBONLY" \
  AGENT_WEB_ONLY=1 -- testssl http://54.166.141.194
# Política de intake (AGENT_FORBID): prohíbe una tool concreta aunque no sea web-only
expect_deny "intake: AGENT_FORBID=nmap denegado" "$SF_IP" "DENY-POLICY" \
  AGENT_WEB_ONLY=0 AGENT_FORBID=nmap -- nmap http://54.166.141.194

echo "== 4) allowlist GLOBAL de activos (muro independiente del encargo) =="
# scope_in pero controlando la allowlist (fichero y/o variable de entorno).
scope_in_al() { # <scope_file> <allowlist_file> <allowlist_env> <host>
  SCOPE_FILE="$1" SCOPE_ALLOWLIST_FILE="${2:-$TMP/no-allowlist}" SCOPE_ALLOWLIST="${3:-}" \
    bash "$SCOPE_SH" check "$4" >/dev/null 2>&1
}
SF_8="$TMP/scope-8.txt";   printf 'Objetivo: http://8.8.8.8\n'       > "$SF_8"
SF_113="$TMP/scope-113.txt"; printf 'Objetivo: http://203.0.113.10\n' > "$SF_113"
AL="$TMP/allow.txt"; printf '# labs\n203.0.113.10\nejemplo.com\n'     > "$AL"

scope_in_al "$SF_8"   "$AL" "" "8.8.8.8" \
  && bad "allowlist: host NO pre-aprobado (aunque el brief lo pida) debe bloquearse" \
  || ok "allowlist bloquea host no pre-aprobado aunque el brief lo autorice"
scope_in_al "$SF_113" "$AL" "" "203.0.113.10" \
  && ok "allowlist permite host pre-aprobado" || bad "allowlist permite host pre-aprobado"
scope_in_al "$SF_113" "" "203.0.113.10" "203.0.113.10" \
  && ok "allowlist por variable de entorno permite" || bad "allowlist por env permite"
scope_in_al "$SF_8"   "" "203.0.113.10" "8.8.8.8" \
  && bad "allowlist por env debe bloquear lo no listado" || ok "allowlist por env bloquea lo no listado"
scope_in_al "$SF_DOM" "$AL" "" "api.ejemplo.com" \
  && ok "allowlist permite subdominio de dominio autorizado" || bad "allowlist subdominio"
scope_in_al "$SF_DOM" "$AL" "" "admin.ejemplo.com" \
  && bad "exclusión del encargo debe ganar aun estando en allowlist" \
  || ok "exclusión del encargo gana sobre allowlist (admin bloqueado)"
# CIDR: una línea cubre todo el rango
ALC="$TMP/allow-cidr.txt"; printf '10.0.0.0/24\n172.16.0.0/12\n' > "$ALC"
SF_1005="$TMP/s1005.txt";   printf 'Objetivo: http://10.0.0.5\n'   > "$SF_1005"
SF_1015="$TMP/s1015.txt";   printf 'Objetivo: http://10.0.1.5\n'   > "$SF_1015"
SF_172="$TMP/s172.txt";     printf 'Objetivo: http://172.20.3.9\n' > "$SF_172"
scope_in_al "$SF_1005" "$ALC" "" "10.0.0.5" \
  && ok "allowlist CIDR permite IP dentro del rango (/24)" || bad "allowlist CIDR dentro /24"
scope_in_al "$SF_1015" "$ALC" "" "10.0.1.5" \
  && bad "allowlist CIDR debe bloquear IP fuera del /24" || ok "allowlist CIDR bloquea fuera del /24"
scope_in_al "$SF_172" "$ALC" "" "172.20.3.9" \
  && ok "allowlist CIDR permite IP en /12" || bad "allowlist CIDR en /12"

echo "== 3) intake.sh — fallback por regex (sin API) clasifica web_only =="
# Sin DEEPSEEK_API_KEY => camino determinista por regex.
intake_webonly() {
  local brief="$1" out="$TMP/pol.env"
  DEEPSEEK_API_KEY="" INTAKE_OUT="$out" bash "$INTAKE" "$brief" >/dev/null 2>&1
  grep -q '^AGENT_WEB_ONLY=1' "$out"
}
intake_webonly "centrate en evaluar el chatbot, omite cabeceras TLS" \
  && ok "brief 'chatbot + omite TLS' -> web_only=1" || bad "brief chatbot -> web_only=1"
intake_webonly "enfocate unicamente en la aplicacion web" \
  && ok "brief 'enfocate en la app web' -> web_only=1" || bad "brief app web -> web_only=1"
intake_webonly "haz un pentest completo con recon de infraestructura" \
  && bad "brief 'infra completa' NO debe ser web_only" || ok "brief infra completa -> web_only=0"

echo
echo "== RESUMEN: $PASS OK / $FAIL FALLOS =="
[ "$FAIL" -eq 0 ]
