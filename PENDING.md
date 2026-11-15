# Pendientes

## Modo VDP / producción-segura (pospuesto por el usuario)
**Estado:** pendiente (pospuesto a propósito).

**Qué:** un modo DURO (no confiado al criterio del modelo) que se active cuando el target sea
producción/VDP, para cumplir las reglas del programa (p.ej. nebraska.edu VDP: nada de DoS,
stress, ni manipular/destruir datos). Debería:
- Prohibir `replay` (concurrencia = parece stress testing).
- Prohibir métodos destructivos (PUT/DELETE/PATCH que cambien estado); solo lectura/PoC mínima.
- Cap de impacto: demostrar con evidencia mínima, no explotar a fondo ni pivotar.
- Ritmo contenido (rate-limit) para no parecer un ataque.

**Por qué importa:** correr el agente agresivo tal cual contra producción VDP puede romper el
safe harbor del programa y causar daño real. Implementación probable: flag activable por el
brief o detectado por el intake, que fija AGENT_FORBID (replay) + directiva dura en el prompt.

## Credenciales por el chat (auth) con Cloudflare KV
**Estado:** pendiente (pospuesto a propósito).

**Qué:** poder pasar las credenciales de un sitio con autenticación directamente desde
Telegram, manteniendo el doble check (botón ✅) y sin que las credenciales se vean en el
chat ni acaben en `scope.txt`/logs.

**Por qué necesita KV:** el Worker es stateless. Para que al pulsar ✅ se recuperen las
credenciales sin mostrarlas en el mensaje, hay que guardar la petición pendiente (brief +
creds) del lado del servidor. Cloudflare KV (con TTL corto, p.ej. 5 min) es el sitio.

**Diseño previsto:**
- Crear un namespace KV en Cloudflare y enlazarlo al Worker como binding `PENDING`.
- Al mandar un encargo con credenciales, el Worker guarda `{brief, creds}` en KV con una
  clave aleatoria y TTL corto; el `callback_data` del botón lleva solo esa clave.
- Al pulsar ✅, el Worker lee KV, dispara `repository_dispatch` con las creds en un campo
  SEPARADO del brief (`client_payload.creds`), y borra la clave de KV.
- El workflow escribe `creds.txt` desde ese campo vía env (NUNCA inline, para que no salga
  en logs). `run-tool.sh` ya sustituye `__CREDS_USER__`/`__CREDS_PASS__`, así que las
  credenciales no entran al modelo.

**Restricción de seguridad:** solo credenciales de laboratorio/test, nunca reales ni de
producción. Aun con KV, las creds pasan por el `client_payload` del evento (historial de
GitHub); aceptable para labs con credenciales de prueba.

**Mientras tanto:** la autenticación se configura con el secret `TARGET_CREDS` del repo
(formato `user=...\npass=...`), que el workflow materializa en `creds.txt`.
