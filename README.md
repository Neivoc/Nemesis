# ai-pentest — Pentest interno automatizado (activos propios y autorizados)

Pipeline de pentesting **interno** para activos **propios y autorizados**, que corre en
un runner self-hosted dentro de la red. Cuatro fases: recon pasivo → active-scan
automático (activo no destructivo) → análisis por IA → pruebas activas de alto impacto detrás de
aprobación manual. Cada corrida entrega un `report.md` con hallazgos priorizados y
mapeados a OWASP (web Top 10 y LLM Top 10).

> ⚠️ **Úsalo solo contra sistemas que te pertenecen o para los que tienes autorización
> explícita por escrito.** El alcance se controla en `scope.txt` y se valida en el
> workflow (`scope.sh`).

---

## Estructura del repo
```
Dockerfile                 Capa 1 · imagen = SOLO herramientas
scope.txt                  allowlist de dominios/subdominios
scope.sh                   control de alcance (check + filtro de terceros)
triage.sh                  Capa 2 · harness (fan-out paralelo + sintetizador)
llm-scan.sh                colector de pruebas a chatbots LLM (garak)
js-mine.sh                 minería de bundles JS (secretos/endpoints)
agent.sh                   harness del AGENTE autónomo (modo agéntico)
tools/run-tool.sh          ejecución controlada del agente (allowlist+scope+auditoría)
report-format.md           plantilla del informe por hallazgo (CVSS, PoC, HTTP Burp)
skills/                    Capa 2 · checklists por faceta (el "cerebro")
  servicios.md             nmap → servicios expuestos (A05/A06)
  cabeceras.md             curl -I → cabeceras de seguridad (A05)
  tls.md                   testssl.sh → TLS/cifrado (A02)
  nuclei-owasp.md          nuclei.jsonl → OWASP Top 10 web
  xss.md                   dalfox → XSS (A03)
  jwt.md                   jwt_tool → JWT (A02/A07)
  secretos.md              js-mine → secretos/endpoints en JS (A05/A02, CWE-798)
  api-owasp.md             arjun/params → superficie API (OWASP API Top 10 2023)
  llm-owasp.md             garak → OWASP Top 10 LLM
playbooks/                 guías ACTIVAS del agente (cómo y cuándo probar)
  inyeccion-y-validacion.md  SQLi/NoSQLi/comandos/validación de entradas (A03)
  logica-y-flujos.md         lógica de negocio, IDOR, autorización, flujos (A01/A04)
  race-conditions.md         race conditions / TOCTOU (A04, CWE-362)
  api-top10.md               OWASP API Security Top 10 2023 (BOLA, BFLA, SSRF, ...)
  web-top10.md               OWASP Web Top 10 2021, cobertura activa punta a punta
  llm-top10.md               OWASP Top 10 LLM: chatbots (prompt injection, excessive agency)
bench/                     benchmark de calidad
  score.sh                 puntúa detección vs. esperado
  expected-vampi.txt       categorías esperadas contra VAmPI
.github/workflows/
  ai-pentest.yml           Capa 3 · orquestación (4 fases + gate)
  benchmark.yml            mide la calidad del agente
```

## Las 3 capas

| Capa | Qué es | Dónde vive |
|------|--------|-----------|
| **1 · Caja de herramientas** | Imagen Kali con scanners + runtime IA. **Sin lógica.** | `Dockerfile` → imagen |
| **2 · Agente de análisis** | Subagentes que leen hallazgos y escriben el informe. | `triage.sh` + `skills/` **en el repo** |
| **3 · Orquestación** | Encadena fases, valida alcance, pone el gate. **No es un agente.** | `.github/workflows/` |

### Principios no negociables
1. **El alcance manda.** Solo dominios de `scope.txt`. Lo valida `scope.sh` en el workflow, **nunca la IA**.
2. **La IA no ejecuta nada.** Solo lee hallazgos y escribe informes. OpenCode en `PLAN_MODE` (sin tools).
3. **Las pruebas activas van detrás de aprobación manual** (GitHub environment con *required reviewers*).
4. **Reproducibilidad:** imagen con tag fijo versionado; el harness, fijado por el commit de git.

---

## Capa 1: qué trae la imagen
Scanners: `nmap, nuclei, sqlmap, ffuf`. Activo no destructivo: `dalfox` (XSS), `arjun` (params),
`jwt_tool` (JWT), `trufflehog` (secretos en JS). Superficie: `httpx`, `katana`. TLS: `testssl.sh`. Wordlists: `seclists`
(en `/usr/share/seclists`). LLM: `garak` (on-demand). Utilidades: `jq, curl`. Runtime IA: `nodejs/npm` +
OpenCode. Templates de nuclei horneadas. **Ninguna lógica de negocio.**

## Capa 2: subagentes paralelos + skills
`triage.sh` hace **fan-out**: un subagente por faceta **en paralelo** (`&`/`wait`), cada uno
con su *skill* + sus datos, y un **sintetizador** consolida en `report.md`.

```
servicios · cabeceras · tls · nuclei · xss · jwt · secretos · llm   →  (en paralelo)  →  sintetizador → report.md
```
- **Skills** = `skills/*.md`. Añadir faceta = una línea en `FACETS` de `triage.sh` + su skill.
- **Backend:** solo **DeepSeek** vía OpenCode (`PLAN_MODE`), sin fallback. Requiere `DEEPSEEK_API_KEY`.
- **Tiempos:** el harness registra la duración de cada subagente y del total (ver logs).

## Formato del informe (`report-format.md`)
Tanto el sintetizador (`triage.sh`) como el agente (`agent.sh`) inyectan
`report-format.md` en su prompt. Cada hallazgo lleva: título, severidad y vector
CVSS 3.1, componente afectado con método y URL, descripción, impacto, recomendación
puntual, y una PoC replicable con el tráfico HTTP en crudo estilo Burp. Edita ese
fichero para cambiar el formato sin tocar los harnesses.

## Modo agéntico (`agent.sh`)
Alternativa al pipeline analista: la IA **decide y ejecuta** las herramientas por sí
misma e itera. Solo puede lanzarlas vía `tools/run-tool.sh`, que impone **allowlist**
(solo no destructivas), **scope** por dominio y **auditoría** (`out/agent-audit.log`).
La contención real es el contenedor efímero del runner interno y la ausencia de tools
destructivas en esta fase; el prompt no es una cárcel.

### Trigger: push a `scope.txt` en `main`
El workflow **`agentic-pentest.yml`** se dispara con un push que modifique `scope.txt`
en `main`. `scope.txt` lleva dos partes:
- **Directivas** en líneas `#@` (texto libre que el agente lee como guía): `#@ target:`
  la URL a evaluar, y líneas `#@ ...` con qué priorizar, qué omitir, contexto.
- **Allowlist** de hosts que `scope.sh` impone en código.

El workflow extrae el `#@ target:`, **valida el host contra la allowlist** (las directivas
en prosa no pueden ampliar el alcance) y lanza `agent.sh` con las directivas como guía.
Las exclusiones tipo "omite /ruta" son **honradas por el agente**, no forzadas; si una
exclusión es crítica, sácala del scope a nivel de host.

## Alcance por dominio (`scope.sh`)
`scope.txt` lista dominios/hosts; entra el dominio **y cualquier subdominio**. `scope.sh` hace dos cosas:
- `scope.sh check <host>` — valida el target antes de tocarlo (lo usa el workflow).
- `scope.sh filter` — lee hosts por stdin y **descarta los de terceros**. Clave cuando se
  descubren hosts (subdominios, APIs externas): **nunca** se toca lo que no esté en scope.

## Faceta LLM (chatbots) — fase activa
Si pasas `llm_endpoint` al lanzar el workflow, la fase `active-sensitive` (tras aprobación) corre
`llm-scan.sh` → garak contra el chatbot (prompt injection, fuga, etc.) y genera un addendum
`report-llm.md` mapeado a **OWASP LLM Top 10**. Es testing **activo**, por eso va tras el gate.
> `llm-scan.sh` trae una plantilla REST para garak que **debes ajustar** al payload/headers de tu API.

---

## Medir el rendimiento

**Velocidad/coste:** `triage.sh` loguea la duración por subagente y total; las fases se ven
en la timeline de Actions.

**Calidad (lo importante):** workflow **`benchmark.yml`** — levanta VAmPI (API vulnerable) como
service container, corre recon + triage y puntúa con `bench/score.sh` cuántas categorías
esperadas (`bench/expected-vampi.txt`) aparecen en el informe. Da un **score %** para comparar
objetivamente cambios de prompts/skills, y puede actuar de gate (`min_score`). Ajusta el fichero
de esperados según madures las skills.

---

## Versiones pinneadas (reproducibilidad — A TENER EN CUENTA)
Para que la imagen no cambie sola al reconstruirla, estas versiones están **FIJADAS** en el
`Dockerfile`. No las cambies "a la ligera": súbelas **a propósito** y re-valida con una corrida.
- **OpenCode `1.19.5`** — `agent.sh` usa `opencode run --auto` (auto-aprueba permisos en CI;
  existe en 1.19.5). Si subes de versión, confirma que `--auto` sigue igual.
- **Playwright `1.56.0`** y **`@playwright/mcp` `0.0.41`** — navegador headless. Hoy el navegador
  está **detrás de un opt-in** (`AGENT_BROWSER_MCP=1`, apagado por defecto) por un bug del MCP.
- **Imagen** `docker.io/ares001/kali-linuxia:v1.5.0` — referenciada en los workflows.

> Cambiar el `Dockerfile` **no** afecta a la imagen que ya corre; solo aplica al **reconstruir**.

## Consola de Telegram (menú del bot)
El bot `telegram/worker.js` (Cloudflare Worker) es la consola de mando. Menú:
- **🎯 Nuevo escaneo** — elige un objetivo de la allowlist con un botón (o "URL libre"). Antes de
  lanzar puedes: **⚙️ Perfil** (rápido / profundo / solo web / chatbot / VDP-seguro, que orienta la
  política vía intake) y **💬 contexto adicional** (respondes a la tarjeta de confirmación con notas
  —p.ej. "el login está en /admin"— y se añaden al encargo que lee el agente). Todo stateless.
- **📋 Objetivos** — ver / **añadir** / **quitar** dominios autorizados (`allowlist.txt`) desde el
  chat, con confirmación. El Worker commitea el cambio vía GitHub Contents API (no dispara escaneo).
- **🗂️ Historial / 📊 Estado** — últimos pentests y qué corre ahora (requiere `Actions: Read` en el PAT).
- **❓ Ayuda / Alcance** — muestra la allowlist vigente y las reglas de uso.
> El target siempre se **revalida en código** (`scope.sh` + `allowlist.txt`) en el workflow: ni las
> notas ni la URL libre pueden sacar el escaneo del alcance autorizado.

### Alcance multi-host por escaneo (efímero)
Para un proyecto con varios dominios, en vez de cocer nada en el repo, añade una línea **`alcance:`**
en el encargo (o en las notas del bot):
```
target: https://app.cliente-x.com/login
alcance: api.cliente-x.com, *.staging.cliente-x.com, 10.20.0.0/24, otrodominio.io
```
`scope.sh` autoriza **solo para ese escaneo** esos hosts (dominio+subdominios, `*.dom`, IP o CIDR);
cualquier otro host se descarta. No se commitea nada: el alcance se **indica**, no vive en el repo.

## Acciones por hallazgo en Telegram (botones)
Al terminar una corrida, el bot manda un mensaje con botones **[🔍 Verificar #N] [⬆️ Escalar #N]**
por cada hallazgo de `out/findings.json`. Al pulsarlos, el Worker **relee** ese hallazgo del
texto del mensaje (stateless, sin base de datos) y dispara un **seguimiento dirigido** a ese solo
hallazgo (un `telegram-scan` normal con un encargo enfocado):
- **Verificar**: lanza directo; confirma si el hallazgo es real con PoC mínima y no destructiva.
- **Escalar**: pide **confirmar** (✅) antes de lanzar; pruebas más intensas, sin DoS/stress ni
  destrucción de datos. El host del hallazgo se **revalida contra `allowlist.txt`** antes de tocarlo.
> ⚠️ Esto requiere **re-desplegar `telegram/worker.js`** en Cloudflare (trae los handlers nuevos
> `v:` / `e:` / `eg:`). El workflow ya manda los botones sin tocar nada más.

## Build + push a Docker Hub (con tag versionado)
```bash
docker build -t ares001/kali-linuxia:v1.4.1 .
trivy image --severity HIGH,CRITICAL --exit-code 1 ares001/kali-linuxia:v1.4.1  # escanear antes
docker login
docker push ares001/kali-linuxia:v1.4.1
```
Sustituye `ares001` aquí y en los dos workflows (`IMAGE` y `container.image`). Sube el tag al
cambiar la **imagen**; los cambios de **prompts/skills** no necesitan rebuild (van por git).

## Lanzar una corrida
Actions → **ai-pentest** → *Run workflow* → `target` (debe casar con `scope.txt`); opcional `llm_endpoint`.
1. `recon-scan`: valida alcance y recoge en paralelo servicios, nuclei, cabeceras y TLS.
2. `active-scan` (**automático**, activo no destructivo): dalfox (XSS), arjun (params), nuclei DAST/fuzz, jwt_tool y js-mine (secretos/endpoints en bundles JS). Escaneo autenticado si hay `SCAN_AUTH_HEADER`/`SCAN_JWT`.
3. `ai-triage`: `triage.sh` (subagentes + sintetizador) → `report.md`.
4. `active-sensitive`: **espera aprobación**, re-valida alcance, `sqlmap` dirigido y (si hay `llm_endpoint`) pruebas LLM → `report-llm.md`.

Para medir calidad: Actions → **ai-pentest-benchmark** → *Run workflow*.

---

## Qué configurar a mano antes del primer run
### En GitHub (repo → Settings)
- **Secret:** `DEEPSEEK_API_KEY`.
- **Secrets opcionales (escaneo autenticado):** `SCAN_AUTH_HEADER` (ej. `Authorization: Bearer <token-de-test>`) y `SCAN_JWT` (un JWT de test a analizar).
- **Environment:** `pentest-active` con **Required reviewers**.
- **Runner:** self-hosted con la etiqueta **`internal`**.
### En Docker Hub
- Repo `ares001/kali-linuxia`; imagen construida, escaneada con `trivy` y publicada con tag fijo (`v1.4.1`).
### En el repo
- Rellenar `scope.txt` con tus dominios; reemplazar `ares001` en los workflows.

---

## Reglas de uso
- **Solo** dominios en `scope.txt` con autorización explícita. Los hosts descubiertos que sean de **terceros se descartan** (`scope.sh filter`): escanearlos sin permiso es ilegal.
- Lo que pueda alterar datos (sqlmap con escritura, pruebas LLM) va **solo** contra staging desechable y tras aprobación.
- La IA nunca decide el alcance ni ejecuta herramientas; es un asistente de redacción de informes.
