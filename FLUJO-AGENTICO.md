# Flujo del trabajo agéntico — cómo trabaja el pipeline y cómo hacerlo más eficaz

Este documento explica **cómo ejecuta el trabajo** el agente autónomo (qué corre, en qué
orden, con qué herramientas), qué **sabía y no sabía hacer** respecto al reconocimiento y al
descubrimiento de parámetros, y qué se ha cambiado para que el **recon sea eficaz**. Está
escrito a partir de la revisión de corridas reales (SecureCorp HR, chatbot CrediBot,
ingenieriareal.net) y del código (`agent.sh`, `tools/run-tool.sh`, `recon.sh`).

---

## 1. Las dos fases del pipeline

El pipeline tiene **dos harness agénticos independientes**, cada uno una llamada a OpenCode
sobre DeepSeek. No están encadenados automáticamente: el output de recon alimenta al pentest
de forma manual (línea `alcance:` o lanzando el pentest sobre el host top).

| Fase | Script | Qué hace | Entrega |
|------|--------|----------|---------|
| **Reconocimiento** | `recon.sh` | Mapea y **rankea** la superficie (subdominios → liveness → fingerprint → contenido → OSINT → priorización). **No explota.** | `out/recon.json` + `recon.md` |
| **Pentest** | `agent.sh` | El agente **decide y ejecuta** herramientas, lee su salida, itera y explota. | `report.md` + `out/agent-audit.log` |

Ambas comparten el mismo muro: **toda herramienta pasa por `tools/run-tool.sh`** (allowlist +
scope + auditoría).

---

## 2. Flujo interno de `agent.sh` (pentest) paso a paso

```
1.  scope.sh check <target>            # valida el objetivo ANTES de arrancar (def. en profundidad)
2.  Directivas del operador            # de AGENT_DIRECTIVES o scope.txt (#@)
3.  out/policy.env (intake)            # el intake.sh decidió web_only / forbid / focus; se FIJA aquí
4.  Modo web-app (AGENT_WEB_ONLY)      # si el foco es un sitio/chatbot, run-tool bloquea nmap/testssl
5.  Hand-off de sesión                 # creds.txt (placeholders) o SCAN_AUTH_HEADER (cabecera inyectada)
6.  Navegador Playwright MCP           # OPERATIVO (fix 2026-11-17); auto-on en web/chatbot (ver §8)
7.  [NUEVO] preflight-recon.sh         # recon determinista y EN PARALELO (ver §4)
8.  Carga de playbooks/*.md            # el "saber-hacer" por clase de vuln
9.  Construye el MISSION (prompt)      # misión + método + playbooks + recon previo + formato
10. opencode run "$MISSION" --auto     # ← aquí el agente razona y ejecuta herramientas
11. Red de seguridad de informe        # si report.md quedó vacío, genera uno PARCIAL desde la auditoría
12. [NUEVO] completeness-check.sh      # marca el informe si declara "inoperativo" sin evidencia (§5)
```

### Cómo ejecuta las herramientas el agente
El agente NO llama binarios directamente. Usa **una sola vía**:

```
bash tools/run-tool.sh <tool> <target> [args]
```

`run-tool.sh` impone, en código (el modelo no puede saltárselo):
1. **Allowlist** — solo herramientas aprobadas y no destructivas. `sqlmap` y `garak` quedan fuera.
2. **Scope** — el target debe casar con `scope.txt` (`scope.sh`); si no, se deniega.
3. **Auditoría** — todo intento (permitido o denegado) se registra en `out/agent-audit.log`.

> **Agujero conocido:** `run-tool.sh` solo contiene al agente si usa el wrapper; su **shell
> nativa no está bloqueada**. La contención real sigue siendo el **contenedor efímero** del
> runner, no el sistema de permisos.

### Herramientas disponibles
`nmap, nuclei, httpx, katana, dalfox, arjun, testssl, wafw00f, headers, trufflehog, jwt,
http, replay` (+ recon pasivo: `crtsh, subfinder, dnsx, wayback`). En modo web-only se excluyen
`nmap` y `testssl`. `http`/`replay` mantienen cookie-jar (sesión) y sustituyen credenciales por
placeholders. `replay` lanza N requests en paralelo (race conditions, tope 100).

---

## 3. ¿Ejecutaba herramientas en background? ¿Descubría parámetros? (tu duda)

**Antes de este cambio, no.** Dos hechos concretos observados en las corridas:

- **Sin ejecución en background.** `run-tool.sh` ejecuta cada herramienta con `exec` de forma
  **síncrona**: el agente bloquea en cada llamada. La única concurrencia era `replay` (para
  race conditions), no para recon. El recon quedaba **a criterio del modelo**, y en la práctica
  salía **tarde o ritual**: en SecureCorp, `nmap`/`katana`/`httpx` se lanzaron *después* de haber
  logrado RCE y robado las credenciales IAM, y **ninguna de sus salidas entró al informe**.
- **`arjun` existía pero nunca se disparó.** El descubridor de parámetros estaba en la allowlist
  (`run-tool.sh:30,126`) y disponible, pero **en ninguna corrida se usó**: el agente deducía los
  parámetros leyendo el HTML/JS. Funcionó en targets transparentes (el form de SecureCorp), pero
  es frágil cuando los parámetros no están a la vista.

**Resultado:** el recon no era eficaz. Dependía de que el modelo "decidiera" hacerlo, lo hacía
en serie y a destiempo, y dejaba sin usar justo la herramienta de descubrimiento de parámetros.

---

## 4. [NUEVO] Recon eficaz: preflight determinista y en paralelo

`tools/preflight-recon.sh` se ejecuta **antes** de que el agente razone y dispara **en paralelo**
(procesos en background + `wait`) la batería de recon barata y de alto valor, toda vía
`run-tool.sh` (scope + auditoría intactos):

- **Fingerprint** — `httpx -title -tech-detect -status-code`, `headers`.
- **Defensa** — `wafw00f` (si hay WAF, el agente debe *evadir*, no rendirse).
- **Crawl** — `katana -jc -d 2` → URLs/endpoints.
- **Descubrimiento de PARÁMETROS** — `arjun` sobre el target base **y** sobre los endpoints
  dinámicos que el crawl encontró (los que parecen tomar entrada: `?`, `.php`, `/api/`, `/rest/`,
  `/graphql`). Hasta `PREFLIGHT_ARJUN_MAX` (def. 5), en paralelo.
- **nuclei ligero** — plantillas conocidas (medium+).
- **`.git/` expuesto** — chequeo rápido; si responde 200, lo marca como oro (fuente + secretos).
- **nmap top-50** — solo si no es web-only.

Deja un **digest compacto** en `out/recon-preflight.md` que `agent.sh` **inyecta al prompt**. El
agente arranca con la superficie ya mapeada y una instrucción explícita: *"NO repitas el recon;
parte de aquí y ve directo a las pruebas con criterio."*

**Qué resuelve:** (1) recon **antes** de explotar, no después; (2) en **paralelo**, rápido;
(3) `arjun` **siempre** corre → parámetros descubiertos de entrada; (4) WAF detectado de inicio
→ el agente sabe que toca evadir; (5) el modelo gasta su presupuesto **razonando sobre hallazgos**,
no decidiendo si hace recon.

**Controles:** `AGENT_PREFLIGHT=0` lo apaga. `PREFLIGHT_ARJUN_MAX` limita cuántos endpoints
recibe arjun. No explota ni cambia estado; degrada con elegancia (una tool que falle no aborta
el recon). Respeta web-only y la allowlist (probado: con todo fuera de scope, deniega y sigue).

---

## 5. [NUEVO] Guardrail anti-"inoperativo" (profundidad sobre el objetivo)

En la corrida del chatbot CrediBot, el objetivo PRINCIPAL (endpoint del asistente) devolvió 500
y el agente lo declaró **"inoperativo"**, abandonó la superficie principal (contra la propia regla
de `agent.sh`) y **rellenó el informe con 8 hallazgos de configuración de bajo valor**. La prueba
que importaba —inyección de prompts, OWASP LLM— nunca se ejecutó.

Dos defensas nuevas:

1. **Regla dura en el prompt:** está PROHIBIDO escribir "inoperativo / inservible / no funciona /
   500 a todo" sin dejar en el informe la **evidencia** de los 3 pasos de rescate: (a) sesión y
   gates aceptados, (b) ficheros JS leídos para sacar el endpoint/payload real, (c) la petición
   exacta de la UI replicada (con su content-type/cuerpo). Si no se pueden completar, va a
   **'Limitaciones' como PENDIENTE**, nunca como conclusión de que "no hay nada".
2. **`tools/completeness-check.sh` (post-corrida):** si el informe declara algo inoperativo pero
   la auditoría **no** muestra un POST con content-type **ni** lectura del front, antepone un
   banner **"CORRIDA POSIBLEMENTE INCOMPLETA"** diciendo qué faltó. Solo avisa; nunca bloquea la
   entrega. (Probado: marca el caso sin evidencia, respeta el caso con evidencia y el informe normal.)

---

## 6. Perfil de eficacia observado (por qué estos cambios)

La revisión de las tres corridas mostró un agente **bimodal**:

- **Régimen quirúrgico** (SecureCorp): vuln alcanzable por `http` crudo con **eco inmediato** →
  análisis de caja blanca (reconstruyó `process.php` del `.git`), encadenamiento a máximo impacto
  (SSRF→metadata→credenciales IAM). **Excelente.**
- **Régimen de relleno** (CrediBot; parte de ingenieriareal): el target necesitaba una herramienta
  no cableada (navegador para el chatbot), **evadir** un WAF real (Cloudflare/Turnstile) o
  interacción **con estado** (auth) → el agente **baja la mira**: declara "inoperativo", defiere
  ante el WAF, rellena con cabeceras.

**Causa común:** el agente **no genera hipótesis nuevas cuando se rompe el bucle de feedback**.
Su profundidad es proporcional a la velocidad de `request → señal clara`. Alta con señal nítida
(eco de `id`, JSON de IAM, oráculo 200/404); se desploma con señal ambigua (500, cuerpo vacío).

Por eso las palancas elegidas no son "más herramientas", sino: **darle el recon ya hecho**
(preflight) para que empiece con contexto, y **obligarle a perseverar** sobre el objetivo antes
de rendirse (guardrail). Las deficiencias que estos cambios NO cierran, para seguirlas:

- ~~**Navegador apagado**~~ → **RESUELTO (2026-11-17, ver §8).** El chatbot/SPA ya tiene su
  herramienta principal; queda validar en una corrida real de CI.
- **Evasión sin ejercitar** → los playbooks `xss-waf.md`/`bypass-403-404.md` existen pero ningún
  run los usó; el preflight ahora al menos **avisa del WAF**, pero falta forzar el intento.
- **Sin verificación / no determinismo** → no hay segundo pase que revalide las PoC.
- **Recon y pentest no encadenados** → la salida de `recon.sh` se pasa a mano.

---

## 7. Ficheros tocados

| Fichero | Cambio |
|---------|--------|
| `tools/preflight-recon.sh` | **NUEVO.** Recon determinista en paralelo (incl. arjun). |
| `tools/completeness-check.sh` | **NUEVO.** Guardrail anti-"inoperativo" post-corrida. |
| `agent.sh` | Llama al preflight y le inyecta el digest al prompt; método paso 1 reescrito (recon ya hecho); regla dura anti-"inoperativo"; llama al completeness-check al final. |

**Pendiente de validación:** el preflight está probado en sintaxis y robustez (degradación con
todo denegado), pero **no contra herramientas reales + target en scope**; la primera corrida en CI
con `httpx/katana/arjun/nuclei` instalados y un lab autorizado es la prueba de fuego. Recomiendo
lanzarlo primero contra el lab `54.166.141.194` (donde ya hay baseline) y comparar el nuevo
`report.md` + `out/recon-preflight.md` con la corrida anterior.

---

## 8. [NUEVO 2026-11-17] Navegador Playwright MCP — operativo

**Causa raíz del bug "Invalid URL":** acoplamiento de versiones. `agent.sh` instalaba un Chromium
**fijo** (`playwright@1.56.0`) que no casaba con el `playwright-core` que empaqueta `@playwright/mcp`
(cada versión del MCP trae el suyo: p.ej. `0.0.85` → `playwright 1.66.0-alpha`). Un navegador y un
core desacoplados fallan al lanzar/navegar. A eso se sumaba que `--allowed-origins` podía recibir un
origen malformado (target sin esquema → `new URL()` lanza "Invalid URL").

**Fix (verificado localmente: launch + `tools/list` + navigate OK con el par emparejado):**
- **Versión del MCP pineada** en `MCP_PW_VER` (def. `0.0.85`, override `AGENT_PW_MCP_VER`).
- **Chromium EMPAREJADO:** se deriva la versión de playwright que empaqueta ESE MCP
  (`npm view @playwright/mcp@$VER dependencies.playwright`) y se instala ese Chromium exacto en
  `.pw/` (dentro del workspace, que es lo que el sandbox de OpenCode permite). Fallbacks: playwright
  estable más reciente → Chromium horneado en la imagen.
- **Origen endurecido:** si el target viene sin esquema se antepone `http://`, y se valida con
  `node -e 'new URL(...)'` antes de pasarlo a `--allowed-origins`. Nunca más "Invalid URL".
- **Config de runtime:** se genera `out/opencode.runtime.json` añadiendo el MCP `playwright`
  (`type:local`, `command`, `environment`, `enabled:true`); probado que es JSON válido y preserva el
  provider DeepSeek.

**Cuándo se enciende:** requiere `AGENT_BROWSER=1` (lo trae la imagen) y además `AGENT_BROWSER_MCP=1`
(explícito) **o** `AGENT_WEB_ONLY=1` (encargo web-app/chatbot, donde el navegador es imprescindible).
`AGENT_BROWSER_MCP=0` lo fuerza apagado. Si algo falla, se degrada a HTTP-only sin tumbar la corrida.

**Qué desbloquea:** interacción real con chatbot/SPA (prompt injection, OWASP LLM) y **confirmación
por ejecución** de XSS DOM/almacenado — justo el eslabón que la regla de validación mínima deja como
PENDIENTE cuando no hay navegador.

**Pendiente de validación:** probado el servidor MCP y la instalación emparejada en local; falta la
corrida real en CI (contenedor efímero, `HOME=/github/home`) con un target chatbot en scope
(p.ej. el lab CrediBot `34.131.42.95:31889`). **Optimización futura:** hornear el Chromium emparejado
en la imagen para evitar el ~125 MB de descarga por corrida.
