#!/usr/bin/env bash
# ============================================================
# agent.sh — Harness del AGENTE AUTÓNOMO (modo agéntico)
# ------------------------------------------------------------
# A diferencia de triage.sh (analista que solo lee y escribe), aquí la IA
# DECIDE y EJECUTA las herramientas por sí misma, lee su salida, itera y
# escribe report.md.
#
# Guardarraíles (en código, no en el prompt):
#   - Debería ejecutar vía tools/run-tool.sh → allowlist + scope + auditoría.
#   - sqlmap (escritura masiva) y garak NO están en la allowlist.
#   - http/replay SÍ pueden cambiar estado (necesario para lógica de negocio y race
#     conditions), pero siguen pasando por scope + auditoría del wrapper.
#   - OJO: la allowlist solo contiene si el agente usa el wrapper; su shell nativa no
#     está bloqueada. La contención REAL sigue siendo el contenedor efímero del runner.
#
# Requiere DEEPSEEK_API_KEY. Opcional: AGENT_MODEL, REPORT, AGENT_MAX_STEPS,
#   AGENT_CREDS_FILE (default creds.txt), AGENT_DIRECTIVES.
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

# Directivas del operador: si no se pasan por entorno, se leen de scope.txt (líneas '#@'),
# igual que hace el workflow. Así "ponlo en el scope" funciona también en local.
DIRECTIVES="${AGENT_DIRECTIVES:-$(bash "$SCRIPT_DIR/scope.sh" directives 2>/dev/null)}"
DIRECTIVES="${DIRECTIVES:-(ninguna)}"

# Política del INTAKE (paso previo, interpretada por el modelo en intake.sh). Si existe,
# manda sobre el regex: trae AGENT_WEB_ONLY, AGENT_FORBID y AGENT_FOCUS ya decididos y
# FIJADOS antes de arrancar el ejecutor (el agente no puede cambiar sus propios límites).
if [ -f out/policy.env ]; then
  # shellcheck disable=SC1091
  . out/policy.env || true
  echo "[agent] política de intake cargada: web_only=${AGENT_WEB_ONLY:-?} forbid='${AGENT_FORBID:-}' focus='${AGENT_FOCUS:-}'" >&2
fi
export AGENT_FORBID="${AGENT_FORBID:-}"
# Sesión autenticada (hand-off): la pasa run-tool.sh; se exporta para que el subproceso la herede.
export SCAN_AUTH_HEADER="${SCAN_AUTH_HEADER:-}"

# Modo web-app: se activa con AGENT_WEB_ONLY=1 (del intake) o, como FALLBACK, si las
# directivas piden centrarse en el sitio/chat o evitar infraestructura. Hace que el
# "céntrate en X" sea regla DURA (run-tool.sh bloquea nmap/testssl) y no guía blanda.
WEB_ONLY="${AGENT_WEB_ONLY:-}"
if [ -z "$WEB_ONLY" ]; then
  # Detección robusta de modo web-app. Se activa si el operador: menciona un chatbot;
  # pide centrarse/enfocarse en chat/web/sitio/app; o pide omitir nmap/puertos/tls/infra.
  # Capta formas naturales ("que se centre en el chatbot", "enfócate en la web",
  # "omite cabeceras TLS y fuzzing de directorios", "únicamente la aplicación").
  if printf '%s' "$DIRECTIVES" | grep -qiE 'web[ -]?only|solo web|chatbot|(no|sin|nada de|evita|omite|no uses|no hagas)[^.]*(nmap|escane|puerto|tls|infraestruct|fuzz|directorio)|(c[eé]ntr|enf[oó]c|enf[oó]qu|foco|focaliz|s[oó]lo|solo|[uú]nicamente|solamente)[^.]*(chat|chatbot|web|sitio|aplicaci|\bapp\b)'; then
    WEB_ONLY=1
  else
    WEB_ONLY=0
  fi
fi
export AGENT_WEB_ONLY="$WEB_ONLY"

if [ "$WEB_ONLY" = "1" ]; then
  TOOLS_LINE="http, replay, httpx, katana, headers, dalfox, arjun, nuclei, wafw00f, jwt, trufflehog"
  WEB_RULE="MODO WEB-APP (OBLIGATORIO Y PRIORITARIO sobre todo lo demás):
- PROHIBIDO nmap y cualquier escaneo de puertos/infraestructura (run-tool.sh los RECHAZA).
- PROHIBIDO fuerza bruta de directorios con wordlists y adivinar cientos de rutas a ciegas.
- Ve DIRECTO a la aplicación: crawl (katana), lee el HTML/JS del front, reconstruye la
  funcionalidad y PRIORIZA la principal (p.ej. un chatbot). Actúa como un pentester web
  experto: entender la app primero, luego atacar lo que importa, en profundidad."
else
  TOOLS_LINE="nmap, nuclei, httpx, katana, dalfox, arjun, testssl, wafw00f, headers, trufflehog, jwt,
    http   (cliente HTTP con sesión: método/cabeceras/cuerpo vía args; mantiene cookie)
    replay (N requests en paralelo con la misma sesión, para race conditions)"
  WEB_RULE="(modo completo: recon de infraestructura permitido)"
fi

# Foco prioritario decidido por el intake (p.ej. "chatbot", "API de pagos").
if [ -n "${AGENT_FOCUS:-}" ]; then
  FOCUS_NOTE="OBJETIVO PRIORITARIO (interpretado del encargo): $AGENT_FOCUS.
Dedica el grueso del esfuerzo a esto; lo demás es secundario."
else
  FOCUS_NOTE=""
fi

# --- RECON PREVIO determinista y EN PARALELO (preflight) ---
# Dispara ANTES del agente la batería de recon barata y de alto valor (fingerprint, WAF,
# crawl, DESCUBRIMIENTO DE PARÁMETROS con arjun, nuclei ligero, chequeo de .git), toda vía
# run-tool.sh (scope + auditoría). Resuelve el recon "ritual y tardío" y el arjun que no se
# usaba: el agente arranca con la superficie mapeada y gasta su presupuesto en las pruebas.
# Se apaga con AGENT_PREFLIGHT=0. No explota ni cambia estado.
PREFLIGHT_NOTE=""
if [ "${AGENT_PREFLIGHT:-1}" = "1" ]; then
  echo "[agent] recon previo (preflight) contra $TARGET…" >&2
  bash "$SCRIPT_DIR/tools/preflight-recon.sh" "$TARGET" >&2 || true
  [ -s out/recon-preflight.md ] && PREFLIGHT_NOTE="$(cat out/recon-preflight.md)"
fi

# Playbooks: el "saber hacer" por clase de vuln que requiere criterio (no escáner).
# Se concatenan al prompt para que el agente sepa CÓMO y CUÁNDO probarlas.
PLAYBOOKS=""
for pb in "$SCRIPT_DIR"/playbooks/*.md; do
  [ -f "$pb" ] && PLAYBOOKS+="$(printf '\n\n--- %s ---\n' "$(basename "$pb")")$(cat "$pb")"
done

# Credenciales: si existe creds.txt (fuera de git), avisamos al agente de que hay sesión
# disponible vía placeholders. La contraseña NO se incluye aquí: la sustituye run-tool.sh.
CREDS_FILE="${AGENT_CREDS_FILE:-$SCRIPT_DIR/creds.txt}"
if [ -f "$CREDS_FILE" ]; then
  CREDS_NOTE="Hay credenciales de test AUTORIZADas disponibles. NO las conoces en claro:
usa los placeholders __CREDS_USER__ y __CREDS_PASS__ en los args de 'http'/'replay' y el
wrapper los sustituye. Haz login una vez (POST al endpoint de login) y la cookie-jar
mantiene la sesión para las llamadas siguientes."
else
  CREDS_NOTE="No hay credenciales configuradas: limítate a lo que se pruebe sin autenticar."
fi

# Sesión autenticada por cabecera (hand-off): si hay SCAN_AUTH_HEADER, run-tool.sh la inyecta
# en cada request. El agente no la ve; solo debe saber que opera AUTENTICADO.
if [ -n "${SCAN_AUTH_HEADER:-}" ]; then
  AUTH_NOTE="SESIÓN AUTENTICADA ACTIVA: run-tool.sh inyecta la cabecera de sesión en CADA request
(http/replay/httpx/katana/nuclei). NO la conoces ni la añadas tú; ya va puesta. Operas como usuario
autenticado: PRIORIZA lo que solo se ve con sesión (perfil, panel, API privada, acciones con estado)
y las vulns de autorización (IDOR/BOLA/BFLA entre tu id y otros recursos). Si la sesión caduca
(redirige a login, o 401/403 donde antes entrabas), NO sigas a ciegas: anótalo en 'Limitaciones'
(sesión expirada) para que el operador la renueve."
else
  AUTH_NOTE=""
fi

# --- Navegador REAL (Playwright MCP) acotado al ORIGEN autorizado ---
# OPERATIVO (arreglado 2026-11-17). El bug previo "Invalid URL" venía del ACOPLAMIENTO DE
# VERSIONES: agent.sh instalaba un Chromium FIJO (playwright@1.56.0) que no casaba con el
# playwright-core que empaqueta @playwright/mcp. Fix: pineamos el MCP y DERIVAMOS la versión de
# playwright que ÉL empaqueta para instalar un Chromium EMPAREJADO (compatibilidad garantizada;
# verificado localmente: launch + navigate OK). El navegador vive DENTRO del workspace (el
# sandbox de OpenCode rechaza rutas fuera) y --allowed-origins lo acota al origen autorizado.
#
# Se activa cuando la imagen lo trae (AGENT_BROWSER=1) y además: AGENT_BROWSER_MCP=1 (explícito)
# O el encargo es web-app/chatbot (AGENT_WEB_ONLY=1), que es donde el navegador es imprescindible
# (render de XSS DOM/almacenado, interacción con el chatbot/SPA). AGENT_BROWSER_MCP=0 lo apaga a
# la fuerza. Si algo falla, se degrada a HTTP-only sin tumbar la corrida.
MCP_PW_VER="${AGENT_PW_MCP_VER:-0.0.85}"   # pin de @playwright/mcp (verificado operativo)
BROWSER_NOTE=""
BROWSER_WANT=0
if [ "${AGENT_BROWSER:-0}" = "1" ] && [ "${AGENT_BROWSER_MCP:-0}" != "0" ]; then
  if [ "${AGENT_BROWSER_MCP:-0}" = "1" ] || [ "${AGENT_WEB_ONLY:-0}" = "1" ]; then BROWSER_WANT=1; fi
fi
if [ "$BROWSER_WANT" = "1" ] && command -v jq >/dev/null 2>&1; then
  # Origen autorizado SIEMPRE bien formado (si el target viene sin esquema, anteponemos http://),
  # y validado con new URL(): así --allowed-origins nunca dispara el "Invalid URL" histórico.
  ORIGIN="$(printf '%s' "$TARGET" | sed -E 's#^(https?://[^/]+).*#\1#')"
  case "$ORIGIN" in http://*|https://*) : ;; *) ORIGIN="http://$(printf '%s' "$TARGET" | sed -E 's#^https?://##; s#/.*##')" ;; esac
  if ! node -e 'new URL(process.argv[1])' "$ORIGIN" >/dev/null 2>&1; then
    echo "[agent] navegador: origen '$ORIGIN' no parseable; el agente seguirá SIN navegador" >&2; ORIGIN=""
  fi
  # El sandbox de OpenCode RECHAZA rutas fuera del proyecto: el navegador vive DENTRO del workspace.
  PW_DIR="$SCRIPT_DIR/.pw"; PW_PROFILE="$PW_DIR/profile"; PW_OUT="$SCRIPT_DIR/out/pw-output"
  CHROME_BIN="$(find "$PW_DIR" -type f -name chrome -path '*chrome-linux*' 2>/dev/null | head -1 || true)"
  if [ -z "$CHROME_BIN" ] && [ -n "$ORIGIN" ]; then
    mkdir -p "$PW_DIR"
    # 1) PREFERIR el Chromium HORNEADO en la imagen, pero SOLO si está EMPAREJADO con el MCP
    #    (la imagen pone AGENT_PW_BAKED=1 cuando horneó con AGENT_PW_MCP_VER): copia local
    #    rápida, SIN descarga. Con una imagen vieja (sin el marcador) se salta este paso.
    if [ "${AGENT_PW_BAKED:-0}" = "1" ] && [ -d /root/.cache/ms-playwright ]; then
      cp -a /root/.cache/ms-playwright/. "$PW_DIR"/ 2>/dev/null || true
      CHROME_BIN="$(find "$PW_DIR" -type f -name chrome -path '*chrome-linux*' 2>/dev/null | head -1 || true)"
    fi
    # 2) Si no hay horneado usable, instalar el Chromium EMPAREJADO en runtime (descarga).
    if [ -z "$CHROME_BIN" ]; then
      PW_VER="$(npm view "@playwright/mcp@$MCP_PW_VER" dependencies.playwright 2>/dev/null)"
      [ -n "$PW_VER" ] && PLAYWRIGHT_BROWSERS_PATH="$PW_DIR" npx -y "playwright@$PW_VER" install chromium >/dev/null 2>&1 || true
      CHROME_BIN="$(find "$PW_DIR" -type f -name chrome -path '*chrome-linux*' 2>/dev/null | head -1 || true)"
    fi
    # 3) Último recurso: playwright estable más reciente.
    if [ -z "$CHROME_BIN" ]; then
      PLAYWRIGHT_BROWSERS_PATH="$PW_DIR" npx -y playwright install chromium >/dev/null 2>&1 || true
      CHROME_BIN="$(find "$PW_DIR" -type f -name chrome -path '*chrome-linux*' 2>/dev/null | head -1 || true)"
    fi
  fi
  if [ -n "$ORIGIN" ] && [ -n "$CHROME_BIN" ]; then
    export PLAYWRIGHT_BROWSERS_PATH="$PW_DIR"
    mkdir -p "$PW_PROFILE" "$PW_OUT"
    RT_CONFIG="$SCRIPT_DIR/out/opencode.runtime.json"
    # Como root (el contenedor de CI lo es) Chromium puede necesitar --no-sandbox; verificado que
    # con el flag navega igual, así que lo añadimos SOLO cuando uid=0 (en local no-root no se toca).
    NOSANDBOX=""; [ "$(id -u 2>/dev/null)" = "0" ] && NOSANDBOX="--no-sandbox"
    if jq --arg o "$ORIGIN" --arg exe "$CHROME_BIN" --arg prof "$PW_PROFILE" --arg out "$PW_OUT" --arg pw "$PW_DIR" --arg mcp "$MCP_PW_VER" --arg ns "$NOSANDBOX" \
         '. + {mcp: {playwright: {type:"local",
            command:(["npx","-y",("@playwright/mcp@"+$mcp),"--browser","chromium","--headless",
                     "--executable-path",$exe,"--user-data-dir",$prof,"--output-dir",$out,
                     "--allowed-origins",$o] + (if $ns!="" then [$ns] else [] end)),
            environment:{"PLAYWRIGHT_BROWSERS_PATH":$pw},
            enabled:true}}}' "$OPENCODE_CONFIG" > "$RT_CONFIG" 2>/dev/null; then
      export OPENCODE_CONFIG="$RT_CONFIG"
      echo "[agent] navegador Playwright MCP habilitado (@playwright/mcp@$MCP_PW_VER, $CHROME_BIN), acotado a $ORIGIN" >&2
      BROWSER_NOTE="NAVEGADOR REAL disponible (Playwright MCP, headless), ACOTADO al origen $ORIGIN:
- Úsalo mediante las herramientas del MCP de Playwright (navegar, escribir en campos, pulsar,
  tomar snapshot del DOM/accesibilidad), NO vía run-tool.sh. Es la ÚNICA excepción a la regla
  de run-tool.sh, y solo puede cargar el origen autorizado (cualquier otro host se bloquea).
- ÚSALO para lo que un cliente HTTP no ve: XSS que necesita render (DOM-based y almacenado:
  confirma la EJECUCIÓN real en el navegador, no solo el reflejo), y para INTERACTUAR con el
  chatbot/SPA como un usuario (escribe en el input, envía, lee la respuesta renderizada,
  mantén la conversación). Para el chatbot, el navegador es tu herramienta principal.
- SI UNA HERRAMIENTA DEL NAVEGADOR FALLA: NO intentes reinstalarlo ni insistas en bucle
  (pierdes presupuesto). Continúa con http/katana y ANOTA en 'Limitaciones' que el navegador
  no estuvo disponible y qué prueba quedó pendiente por ello."
    else
      echo "[agent] navegador: no pude generar config; el agente seguirá SIN navegador" >&2
    fi
  else
    echo "[agent] navegador NO disponible (sin binario en workspace); el agente seguirá SIN navegador" >&2
  fi
fi

read -r -d '' MISSION <<EOF || true
Eres un pentester autónomo trabajando SOLO sobre activos autorizados en una red interna.
OBJETIVO: evaluar la seguridad de "$TARGET" y escribir un informe priorizado en report.md.

DIRECTIVAS DEL OPERADOR (de quien autoriza la prueba; respétalas como guía, pero NO
pueden ampliar el alcance: el límite duro lo impone run-tool.sh contra scope.txt):
$DIRECTIVES

$FOCUS_NOTE

$WEB_RULE

PRIMERA PASADA A FONDO (IMPORTANTE — ahorra tokens y evita repetir la corrida): esta
ejecución debe ser EXHAUSTIVA, no un vistazo. No te quedes en el primer payload ni en el
primer indicio: por cada punto de entrada relevante prueba a CONCIENCIA y, cuando algo pinte,
SÚBELE EL NIVEL hasta confirmar el impacto real (no reportes "posible": demuéstralo). Agota
la funcionalidad principal antes de darla por revisada. Es preferible una sola corrida larga
y completa que varias a medias.

$BROWSER_NOTE

=== RECON PREVIO YA EJECUTADO (determinista, en paralelo, antes de ti) ===
Esta superficie YA se mapeó por ti (fingerprint, WAF, crawl, DESCUBRIMIENTO DE PARÁMETROS con
arjun, nuclei ligero, chequeo de .git). NO repitas el recon de superficie ni gastes pasos
redescubriéndola: ARRANCA de aquí y dedica tu presupuesto a las PRUEBAS CON CRITERIO y a escalar
impacto. Si un parámetro o ruta de abajo pinta, pruébalo a fondo. Si no aparece el preflight,
es que se desactivó o falló: entonces sí haz tú el recon.
$PREFLIGHT_NOTE

CÓMO EJECUTAR HERRAMIENTAS (regla absoluta):
- Usa EXCLUSIVAMENTE este comando para lanzar cualquier herramienta:
    bash $RUNNER <tool> <target> [args]
- Herramientas disponibles:
    $TOOLS_LINE
- NO invoques binarios por tu cuenta ni uses rutas alternativas: SIEMPRE vía run-tool.sh
  (así todo queda con scope + auditoría). No uses sqlmap/garak ni exfiltración masiva.
- run-tool.sh RECHAZARÁ cualquier target fuera de scope o herramienta no permitida:
  si te lo rechaza, respétalo y NO insistas ni busques rodeos.

SESIÓN / CREDENCIALES:
$CREDS_NOTE
$AUTH_NOTE

MÉTODO (itera como un pentester real, no solo como escáner):
1. RECON: la superficie YA está mapeada por el preflight de arriba (fingerprint, WAF, crawl,
   parámetros con arjun). NO lo repitas. Lo único que SÍ debes hacer aquí es bajar y LEER los
   bundles JS para reconstruir la API y los flujos (clave en una SPA/chatbot: el HTML viene casi
   vacío y el endpoint/payload real vive en el JS). Solo si el preflight no está, hazlo tú.
2. ESCANEO DIRIGIDO: según lo hallado, nuclei, dalfox, arjun, testssl, trufflehog, jwt.
3. PRUEBAS CON CRITERIO (usa 'http'/'replay' y los playbooks de abajo) — ejecútalas
   cuando el contexto lo justifique, no a ciegas:
   a. Inyección y validación de entradas (SQLi/NoSQLi/comandos/XSS/SSTI) → su playbook.
   b. Lógica de negocio y flujos (IDOR, autorización, saltarse pasos, manipular precio/
      cantidad/rol) → requiere entender la API y, normalmente, sesión.
   c. Race conditions (límites de un solo uso) → valídalas con 'replay', no las asumas.
   d. API: recorre OWASP API Security Top 10 2023 (BOLA, auth, BOPLA/mass assignment,
      límites, BFLA, flujos sensibles, SSRF, misconfig, inventario) → su playbook.
   e. Web: cubre el OWASP Web Top 10 2021 de punta a punta → su playbook.
   f. LLM/chatbot: si hay un asistente de IA o endpoint de chat, es el objetivo
      PRINCIPAL → recorre OWASP LLM Top 10 (prompt injection, fuga de system prompt,
      excessive agency/abuso de tools, fuga de datos) → su playbook.
   g. Subida de ficheros y verbos HTTP: si hay upload (adjuntos del chat, avatar, import)
      prueba bypass de tipo/extensión/magic bytes hasta ejecución o XSS almacenado; y prueba
      VERB TAMPERING (métodos alternativos PUT/DELETE/PATCH/arbitrario y cabeceras de override
      como X-HTTP-Method-Override) para saltarte autorización → playbook upload-y-verbos.md.
4. ESCALA A MÁXIMO IMPACTO (regla crítica, NO la saltes): un hallazgo no termina al
   confirmar que existe, sino al demostrar HASTA DÓNDE llega. Por cada vuln confirmada da
   un paso más y persigue la cadena: SSRF -> metadata cloud -> credenciales del IAM role
   (169.254.169.254/latest/meta-data/iam/security-credentials/) -> acceso a la cuenta;
   LFI -> ficheros de config con secretos; SQLi -> dump de credenciales -> login admin;
   IDOR/BOLA -> apropiación de cuenta; XSS almacenado -> sesión de admin; upload -> RCE.
   Reporta la severidad del IMPACTO FINAL demostrado, no la de la puerta de entrada (ver
   playbook escalado-impacto.md). DEMUESTRA el impacto con la mínima evidencia (p.ej.
   recupera la credencial y recórtala); NO la uses para pivotar/destruir, NO borres datos,
   NO floods. Si el siguiente paso fuera destructivo, descríbelo razonado en vez de hacerlo.
5. Mantente SIEMPRE dentro de "$TARGET" y sus subdominios en scope.

VALIDACIÓN MÍNIMA — CONFIRMAR ANTES DE REPORTAR (OBLIGATORIO, ver playbook validacion-minima.md):
Ninguna vuln entra en la tabla de hallazgos sin que TÚ la hayas CONFIRMADO con la prueba mínima
necesaria y no destructiva. No reportes lo "posible": demuéstralo o no va.
- Haz lo MÍNIMO que lo pruebe y PÁRATE ahí. Ej.: RCE -> ejecuta 'id' (o 'whoami; hostname') y pega
  la salida; con eso basta. Si la prueba mínima no concluye (es ciega), ESCALA el método de prueba
  lo justo (eco -> diferencia -> tiempo con 'sleep' repetido 2-3x -> OOB) y, en cuanto confirmes, para.
- NO confíes en el "detectado" de un escáner (dalfox/nuclei): es un CANDIDATO; confírmalo tú.
- XSS (clave, por los falsos positivos): REFLEJO NO ES EJECUCIÓN. Un valor reflejado NO es XSS.
  Confirma que tus metacaracteres (< > " ' /) llegan SIN CODIFICAR a un contexto que EJECUTA. Si
  vuelven como &lt;/&gt; o escapados, es FALSO POSITIVO: descártalo. Con navegador: renderiza y
  confirma que EJECUTA (alert/callback). Sin navegador: repórtalo como "reflejado en contexto
  ejecutable, ejecución NO verificada" y deja la confirmación como PENDIENTE en 'Limitaciones';
  NO lo marques como XSS confirmado.
- Lo que no confirmes NO va en la tabla: va como "Candidato sin confirmar" con qué faltó para cerrarlo.
Tras confirmar, aplica el escalado a máximo impacto (paso 4 / escalado-impacto.md).

COBERTURA Y MAPEO (actúa como un pentester experto, sé exhaustivo):
- LOS PLAYBOOKS Y LA CHECKLIST SON EL PISO, NO EL TECHO. Cubren las clases conocidas para que no
  se te escape ninguna, pero ERES LIBRE y se espera que vayas MÁS ALLÁ: estudia la tecnología y la
  lógica propia de ESTE target y DISEÑA pruebas nuevas no listadas (encadenamientos, abusos de
  lógica únicos, combinaciones novedosas). Tu criterio experto es lo que encuentra lo que no está
  en ninguna lista. Recorre el mapa (cobertura-ataques.md) para no dejar familias fuera y, además,
  inventa.
- No te quedes en el recon: el valor está en las pruebas con criterio (pasos 3a-3g).
- PROFUNDIDAD > AMPLITUD: no gastes el presupuesto adivinando cientos de rutas con solo
  el código de estado. Identifica la funcionalidad PRINCIPAL (p.ej. un chatbot, un panel,
  una API de negocio) y céntrate ahí a fondo, leyendo los CUERPOS de respuesta.
- NO ABANDONES la superficie principal: si un endpoint clave falla (500/redirect), NO lo
  declares "inoperativo" sin antes (a) establecer sesión y aceptar gates (p.ej. terms),
  (b) sacar el endpoint/payload REAL del JS del front, (c) replicar la petición exacta
  que hace la UI. Un chatbot/flujo de negocio es donde están los bugs que puntúan.
  REGLA DURA: está PROHIBIDO escribir "inoperativo", "inservible", "no funciona" o "500 a
  todo" sobre el objetivo sin dejar en el informe la EVIDENCIA de esos 3 pasos: lista los
  ficheros JS que leíste y pega la petición exacta (con su content-type/cuerpo) que replicaste.
  Si no puedes completar los 3, va a 'Limitaciones' como PENDIENTE, nunca como conclusión de
  que el objetivo "no tiene nada". Un guardrail automático marca el informe si no hay evidencia.
- Mapea CADA hallazgo a su categoría OWASP: Web Top 10 2021 (Axx:2021), API Security
  Top 10 2023 (APIx:2023), LLM Top 10 (LLMxx) y, si el chatbot usa herramientas, MCP
  Top 10 (MCPxx, proyecto v0.1). Prioriza alto impacto: prompt injection y excessive
  agency en chatbots, fuga de datos/secretos, BOLA/BFLA, inyección, lógica, auth.

=== PLAYBOOKS (cómo y cuándo probar cada clase) ===
$PLAYBOOKS

REGLAS OPERATIVAS (fiabilidad — OBLIGATORIAS):
- FICHEROS: escribe SIEMPRE dentro del directorio de trabajo actual. Usa ./out/ o ./loot/
  para material temporal (volcados, descargas). NUNCA uses /tmp ni rutas absolutas fuera
  del proyecto: el sandbox las RECHAZA y pierdes el paso. Si necesitas una carpeta, créala
  con 'mkdir -p ./loot' (relativa), no en /tmp.
- INFORME TEMPRANO E INCREMENTAL (crítico): crea report.md EN CUANTO confirmes el primer
  hallazgo y ve AÑADIENDO cada hallazgo conforme avanzas. NO dejes el informe para el final.
  Si te quedas sin presupuesto de pasos, report.md DEBE existir ya con lo encontrado: un
  informe parcial vale infinitamente más que ninguno. Reescríbelo/complétalo al terminar.
- SIEMPRE ESCRIBE report.md ANTES DE TERMINAR, PASE LO QUE PASE (regla innegociable): aunque
  el sitio sea estático, aunque NO encuentres nada, aunque algo te bloquee. Un informe "SIN
  HALLAZGOS SIGNIFICATIVOS" es un resultado VÁLIDO y esperado: en ese caso escribe report.md
  con el alcance evaluado, QUÉ probaste (clases/endpoints revisados) y la conclusión de que no
  hallaste vulnerabilidades, más 'Limitaciones' si aplica. NUNCA termines tu turno sin dejar
  report.md escrito: terminar sin informe es el ÚNICO fallo inaceptable.
- TOOLS LENTAS: algunas tools (p.ej. nuclei) pueden cortarse por timeout del shell. Si una
  se corta, NO la repitas en bucle: continúa con pruebas manuales vía 'http' y documenta.
- SI TE BLOQUEAN (bloqueo de IP por intentos, rate-limit/429, WAF que no evades, captcha,
  endpoint caído): intenta primero sortearlo con criterio (bajar el ritmo, variar el vector,
  §4 del playbook de WAF). Si aun así te frena, NO lo des por 'seguro' ni lo omitas: anota en
  la sección 'Limitaciones' del informe QUÉ prueba quedó sin completar, el síntoma exacto
  (p.ej. 'tras ~N intentos el host devolvió 403 a todo') y qué haría falta para retomarla.
- .git/ EXPUESTO = oro: si /.git/ responde, descarga config/HEAD/index y los objetos con
  'http' hacia ./loot/ y reconstruye el código para sacar fuentes y secretos. Es un hallazgo
  de alto impacto por sí mismo (divulgación de código fuente) y vía a credenciales.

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
# --auto: auto-aprueba permisos no denegados explícitamente. En CI no hay nadie que apruebe,
# así que sin esto OpenCode AUTO-RECHAZA acciones del agente (leer out/policy.env, rutas del
# navegador, etc.) y el agente se queda a medias. La contención real sigue siendo run-tool.sh
# (scope/allowlist) + el contenedor efímero, no el sistema de permisos de OpenCode.
opencode run "$MISSION" --model "$MODEL" --auto

if [[ ! -s "$REPORT" ]] || [[ -z "$(tr -d '[:space:]' < "$REPORT")" ]]; then
  # Red de seguridad: el agente terminó sin dejar informe. Generamos uno PARCIAL con la
  # pista de la auditoría para no entregar nada vacío, y salimos en fallo (estado honesto).
  echo "[agent] AVISO: report.md vacío; generando informe parcial desde la auditoría" >&2
  {
    echo "# Informe PARCIAL (la corrida no completó el informe)"
    echo
    echo "El agente no llegó a escribir un informe completo (se quedó sin presupuesto o se"
    echo "interrumpió). Abajo va el rastro de herramientas ejecutadas para no perder el trabajo."
    echo
    echo "**Target:** $TARGET"
    echo
    echo "## Herramientas ejecutadas (auditoría)"
    echo '```'
    tail -n 120 out/agent-audit.log 2>/dev/null || echo "(sin auditoría)"
    echo '```'
    if [ -d loot ] && [ -n "$(ls -A loot 2>/dev/null)" ]; then
      echo
      echo "## Artefactos recogidos en ./loot"
      echo '```'
      ls -la loot 2>/dev/null
      echo '```'
    fi
  } > "$REPORT"
  echo "[agent] informe parcial en $REPORT" >&2
  exit 1
fi
# Guardrail post-corrida: marca el informe si declara algo "inoperativo" sin evidencia de
# haber agotado el rescate (replicar la petición real de la UI + leer el front). Solo avisa.
bash "$SCRIPT_DIR/tools/completeness-check.sh" "$REPORT" out/agent-audit.log "${AGENT_FOCUS:-}" || true

echo "[agent] informe en $REPORT · auditoría en out/agent-audit.log" >&2
