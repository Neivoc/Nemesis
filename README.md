# Nemesis — Pipeline agéntico de pentest y recon (activos autorizados)

Plataforma de **evaluación ofensiva agéntica** que corre **entera en GitHub Actions** y se
opera desde **Telegram**. Una IA (DeepSeek vía OpenCode) **decide y ejecuta** herramientas por sí
misma —siempre a través de un wrapper con allowlist + scope + auditoría— itera, y entrega un
`report.md` con hallazgos priorizados y mapeados a OWASP (Web/API/LLM Top 10), más un
`findings.json` estructurado. Incluye una fase de **reconocimiento** que enumera subdominios y los
**rankea** por probabilidad de vulnerabilidad.

> ⚠️ **Úsalo SOLO contra activos propios o con autorización explícita** (tus labs, un VDP, un
> programa de bug bounty con tu cuenta). Apuntar a terceros sin permiso es ilegal. El alcance se
> valida **en código** (`scope.sh`), nunca por la IA.

---

## Filosofía: cascarón reutilizable
El repo es un **motor genérico**, no está cocido para ningún objetivo. Lo adaptas a cada engagement
con dos perillas, sin tocar código:
- **Alcance → por encargo.** El `target` + la línea `alcance:` viajan en la petición, no en el repo.
- **Comportamiento → perfil.** (rápido/profundo/solo-web/chatbot/VDP-seguro en pentest;
  pasivo/estándar/ruidoso en recon.)

## Fases
| Fase | Harness | Qué hace | Entrega |
|------|---------|----------|---------|
| **Reconocimiento** | `recon.sh` | Enumera subdominios (crt.sh/subfinder), liveness, fingerprint, contenido, OSINT y **puntúa** la superficie | `recon.md` + `out/recon.json` (rankeado) |
| **Pentest** | `agent.sh` | La IA ataca a fondo la superficie (Web/API/LLM Top 10), escala impacto, escribe el informe | `report.md` + `out/findings.json` |
| **Seguimiento** | `agent.sh` | Verifica / escala / repite un hallazgo concreto (desde botones del bot) | `report.md` |

Existe además un **modo analista** (`triage.sh`, sin ejecución: solo lee datos ya recogidos y
redacta) usado por el benchmark; el modo principal es el **agéntico**.

---

## Estructura del repo
```
Dockerfile                 Imagen Kali = SOLO herramientas (sin lógica de negocio)
scope.sh                   control de alcance (cascarón: target + subdominios + alcance: + allowlist)
allowlist.txt              muro GLOBAL opcional de activos (VACÍO por defecto)
scope.txt                  encargo en texto plano (target + directivas); efímero en corridas del bot
intake.sh                  interpreta el encargo -> política (web_only, forbid, foco) en out/policy.env
agent.sh                   harness del PENTEST agéntico
recon.sh                   harness de RECONOCIMIENTO (enum + scoring)
extract-findings.sh        report.md -> out/findings.json (llamada separada al modelo)
tools/run-tool.sh          ejecución controlada (allowlist + scope + auditoría + inyección de sesión)
report-format.md           plantilla del informe por hallazgo (CVSS, PoC, HTTP estilo Burp)
playbooks/*.md             guías ACTIVAS del pentest (XSS/WAF, inyección, lógica, API, LLM, upload...)
recon-skills/*.md          guías del recon (módulos + modelo de scoring A-F)
skills/*.md                checklists por faceta (modo analista / benchmark)
telegram/worker.js         Cloudflare Worker: la consola de Telegram (webhook)
tests/guardrails.sh        batería determinista del muro de prohibiciones (24 casos)
bench/                     benchmark de calidad (VAmPI)
.github/workflows/
  agentic-pentest.yml      pentest: push a scope.txt | repository_dispatch (telegram-scan) | manual
  recon.yml                recon:   repository_dispatch (telegram-recon) | manual
  resend-findings.yml      re-emite botones de hallazgos de una corrida pasada (telegram)
  tests.yml                corre guardrails.sh en cada cambio de scope/intake/run-tool/tests
  benchmark.yml            mide calidad del agente contra VAmPI
```

## Guardarraíles (en código, no en el prompt)
`tools/run-tool.sh` es el **único** punto por el que el agente ejecuta herramientas, e impone:
1. **Allowlist** de herramientas no destructivas (sqlmap con escritura masiva y garak quedan fuera).
2. **Scope**: el target debe casar con `scope.sh` (dominio + subdominios + `alcance:` + allowlist).
3. **Política de intake**: herramientas prohibidas y modo web-only, fijados antes de arrancar.
4. **Auditoría**: todo intento (permitido o denegado) queda en `out/agent-audit.log`.

> **Contención real (honestidad):** la shell nativa del agente NO está bloqueada; la allowlist solo
> aplica si usa el wrapper. La contención de verdad es el **contenedor efímero** de Actions. Cerrar
> esto (filtrado de egress a hosts en scope) es una mejora pendiente.

Las prohibiciones se prueban de forma determinista en `tests/guardrails.sh` (24/24) y en CI
(`tests.yml`): es la red de regresión de "no hace lo que le prohibimos".

## Alcance (`scope.sh`) — el cascarón
- `allowlist.txt` está **VACÍA a propósito**: es un muro GLOBAL *opcional*. Si la rellenas, ningún
  escaneo toca un host que no esté en la lista; vacía ⇒ manda el `target` del encargo.
- Cada encargo lleva su `target`; `scope.sh` acota ese escaneo al **host + sus subdominios** y
  **descarta terceros** (`scope.sh filter`). Esto resuelve "el VDP permite subdominios" sin cocer nada.
- **Alcance multi-host por escaneo (efímero):** añade una línea `alcance:` al encargo:
  ```
  target: https://app.cliente-x.com/login
  alcance: api.cliente-x.com, *.staging.cliente-x.com, 10.20.0.0/24, otrodominio.io
  ```
  `scope.sh` autoriza **solo para ese escaneo** esos hosts (dominio+subdominios, `*.dom`, IP o CIDR).

## Sesión autenticada (bug bounty / apps con login)
No se automatiza el login (que puede llevar MFA/SSO/CAPTCHA): se **reutiliza tu sesión**.
- Te logueas tú y pones tu `Cookie:` o `Authorization: Bearer ...` (admite varias cabeceras, p.ej.
  Cookie + CSRF, una por línea) en el secret **`SCAN_AUTH_HEADER`**.
- `run-tool.sh` la **inyecta en cada request** (http/replay/httpx/katana/nuclei). El valor va por el
  entorno, **nunca entra al contexto del modelo**, y solo llega a hosts **en scope**.
- Si la sesión caduca (login/401), el agente lo anota en *Limitaciones* para que la renueves.
> Roadmap: pegar la sesión **por Telegram** (KV, efímero) para no editar secrets a mano, y
> auto-login (email+pass / OTP por email) para casos sin MFA. Solo cuentas tuyas / de test.

---

## Consola de Telegram (`telegram/worker.js`)
El bot (Cloudflare Worker) es la consola de mando. Es **stateless**: el encargo vive dentro del
propio mensaje-tarjeta (bloque `<pre>`); perfil y contexto se editan **en la tarjeta**.
- **🎯 Nuevo escaneo** — elige objetivo de la allowlist (o URL libre). En la tarjeta: **⚙️ Perfil**
  (orienta la política vía intake) y **➕ Contexto** (fuerza-reply: tu nota se añade al encargo y el
  bot borra tu mensaje → efecto "sub-campo").
- **🔎 Recon** — reconoce un dominio raíz; perfiles pasivo/estándar/ruidoso. Devuelve la superficie
  rankeada.
- **📋 Objetivos** — ver/añadir/quitar `allowlist.txt` desde el chat (commit vía GitHub API).
- **🗂️ Historial / 📊 Estado** — corridas recientes y qué corre ahora (requiere `Actions: Read` en el PAT).
- **🧩 Hallazgos (en historial)** — recupera los hallazgos de una corrida **pasada** y re-emite botones.
- **❓ Ayuda / Alcance** — allowlist vigente y reglas.

El estado de una corrida **evoluciona en un único mensaje** (en curso → finalizado). El target
siempre se **revalida en código** en el workflow: ni las notas ni la URL libre amplían el alcance.

**Secrets del Worker (Cloudflare):** `BOT_TOKEN`, `CHAT_ID`, `GH_TOKEN` (PAT con Contents:write +
Actions:read), `REPO`, `WEBHOOK_SECRET`. Al cambiar `worker.js` hay que **re-desplegarlo**.

### Acciones por hallazgo (botones)
Al terminar, el bot manda un hallazgo por bloque (severidad en color 🔴🟠🟡🔵) con botones:
- **🔍 Verificar** / **⬆️ Escalar** (en un escaneo nuevo) · **⬆️ Escalar** / **🔁 Repetir** (en un seguimiento).
- Al pulsarlos abre una **tarjeta de seguimiento** (con contexto) que dispara una corrida dirigida a
  ese solo hallazgo, **revalidada contra el alcance**.

---

## Herramientas de la imagen (Capa 1)
La imagen (`kalilinux/kali-rolling`) trae **solo herramientas**, sin lógica de negocio. Marcas:
✅ usable por el agente vía `run-tool.sh` (allowlist) · 🔒 presente pero restringida · 🧩 opt-in / on-demand.

**Descubrimiento / superficie**
- `subfinder` ✅ — enumeración pasiva de subdominios (multi-fuente)
- `dnsx` ✅ — resolución y toolkit DNS
- `crtsh` ✅ — subdominios vía crt.sh (cert transparency, por `curl`)
- `httpx` ✅ — probing HTTP: liveness, status, título, tecnología
- `katana` ✅ — crawler (rutas, endpoints, parámetros, JS)
- `nmap` ✅ — puertos y servicios (bloqueado en modo solo-web)

**Escáneres de vulnerabilidades**
- `nuclei` ✅ — escáner por plantillas (templates horneadas en la imagen)
- `dalfox` ✅ — XSS
- `arjun` ✅ — descubrimiento de parámetros HTTP
- `wafw00f` ✅ — fingerprint de WAF
- `sqlmap` 🔒 — SQLi (presente, pero FUERA de la allowlist por su escritura masiva)
- `ffuf` 🔒 — fuzzing de contenido (presente; el agente hace discovery con criterio, no a ciegas)

**Auth / secretos / TLS**
- `jwt_tool` ✅ — análisis y ataque de JWT
- `trufflehog` ✅ — secretos en ficheros/JS
- `testssl.sh` ✅ — TLS/cifrado (bloqueado en modo solo-web)

**Cliente HTTP con sesión (vía `run-tool.sh`)**
- `http` ✅ — request arbitrario con cookie-jar e inyección de `SCAN_AUTH_HEADER`
- `replay` ✅ — N requests en paralelo (race conditions), tope 100
- `headers` ✅ — `curl -I` (cabeceras de seguridad)

**LLM / navegador**
- `garak` 🧩 — escáner de LLM (prompt injection, fuga…); NO horneado (arrastra PyTorch ~6.7 GB),
  se instala on-demand en la fase LLM
- **Playwright + Chromium + `@playwright/mcp`** 🧩 — navegador headless para XSS con render y para
  chatbots/SPA; opt-in (`AGENT_BROWSER_MCP=1`, apagado por defecto por un bug del MCP)

**Wordlists, utilidades y runtime**
- `seclists` — wordlists en `/usr/share/seclists`
- `jq`, `curl`, `git`, `python3` + `venv`, `ca-certificates`
- **OpenCode `1.19.5`** + `nodejs`/`npm` — CLI de IA que conduce a DeepSeek

> Base: `kalilinux/kali-rolling`, así que todo el arsenal de los repos de Kali está a un `apt`
> (vía instalación bajo demanda) aunque no esté horneado.

## Versiones pinneadas (reproducibilidad)
Fijadas en el `Dockerfile`; súbelas a propósito y re-valida con una corrida.
- **OpenCode `1.19.5`** — `agent.sh`/`recon.sh` usan `opencode run --auto` (auto-aprueba permisos en CI).
- **Playwright `1.56.0`** + **`@playwright/mcp` `0.0.41`** — navegador headless, **opt-in**
  (`AGENT_BROWSER_MCP=1`, apagado por defecto por un bug del MCP).
- **Imagen** `docker.io/ares001/kali-linuxia:v1.5.0` — referenciada en los workflows.
- **Instalación bajo demanda:** si el agente necesita una tool de la allowlist que NO esté en la
  imagen, `run-tool.sh` la instala desde los repos de Kali la primera vez que se usa, auditado. No
  es "el agente instala lo que quiera": solo paquetes mapeados de tools ya permitidas. Permite
  mantener la imagen más ligera sin perder capacidad (trade-off: menos reproducible que hornear).
> Cambiar el `Dockerfile` **no** afecta a la imagen que ya corre; solo al **reconstruir**.

## Build + push de la imagen
```bash
docker build -t ares001/kali-linuxia:v1.5.0 .
trivy image --severity HIGH,CRITICAL --exit-code 1 ares001/kali-linuxia:v1.5.0  # escanear antes
docker login && docker push ares001/kali-linuxia:v1.5.0
```
Sustituye `ares001` aquí y en los workflows (`IMAGE` y `container.image`). Los cambios de
prompts/skills/harness **no** necesitan rebuild (van por git); solo tocar la **imagen** lo requiere.

## Lanzar una corrida
- **Desde Telegram** (lo normal): `/menu` → 🎯 Nuevo escaneo o 🔎 Recon → confirma la tarjeta.
- **Manual:** Actions → `recon` o `agentic-pentest` → *Run workflow*.
- **Por git:** un push que modifique `scope.txt` en `main` lanza el pentest.

---

## Qué configurar antes del primer run
### GitHub (repo → Settings → Secrets)
- **`DEEPSEEK_API_KEY`** (obligatorio).
- Opcionales: **`SCAN_AUTH_HEADER`** (sesión autenticada), **`TARGET_CREDS`** (`user=...\npass=...`
  para login simple), **`TELEGRAM_BOT_TOKEN`** / **`TELEGRAM_CHAT_ID`** (notificaciones del bot).
- PAT del Worker (`GH_TOKEN`) con **Contents:write** (allowlist) + **Actions:read** (historial/resend).
### Cloudflare
- Desplegar `telegram/worker.js` con sus variables; webhook de Telegram con `WEBHOOK_SECRET`.
### Docker Hub
- Imagen `ares001/kali-linuxia` construida, escaneada con `trivy` y publicada con tag fijo.

## Reglas de uso
- **Solo** activos propios o autorizados (labs, VDP, bug bounty con tu cuenta). Los hosts de
  **terceros descubiertos se descartan** (`scope.sh filter`).
- Nada de DoS/stress ni destrucción/manipulación de datos; el perfil **VDP-seguro** lo refuerza.
- Las credenciales/sesiones son de **test o tuyas**, nunca de producción ajena, y **no entran al
  modelo** (placeholders / inyección por el wrapper).
