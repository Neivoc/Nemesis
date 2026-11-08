# Playbook · OWASP API Security Top 10 (2023)

Para targets con API REST/GraphQL (lo normal hoy, y SIEMPRE en SPAs). Reconstruye la
API desde los bundles JS y prueba CADA categoría cuando el contexto lo permita. Usa
`run-tool.sh http` (y `replay` para lo concurrente). Mapea cada hallazgo a su "APIx:2023".

## API1 — BOLA (Broken Object Level Authorization)  ← la #1, pruébala siempre
Endpoints con un ID de objeto (`/api/users/{id}`, `/rest/basket/{id}`, `?orderId=`).
Con la sesión del usuario A, pide el objeto de B (cambia el ID). Si responde datos de
otro → BOLA. Prueba IDs numéricos adyacentes, UUIDs vistos en otras respuestas.

## API2 — Autenticación rota
Endpoints sin token que deberían exigirlo; tokens que no caducan; JWT con `alg:none`
o firma débil (usa la tool `jwt`); fuerza bruta sin bloqueo en login; reset de
contraseña predecible. Prueba llamar endpoints protegidos SIN `Authorization`.

## API3 — BOPLA (Broken Object Property Level Authorization)
- **Excessive data exposure**: la respuesta trae campos de más (hashes, roles, PII,
  flags internos) que el cliente no muestra pero el servidor envía. Mira el JSON crudo.
- **Mass assignment**: añade propiedades que no deberías poder fijar en un POST/PUT
  (`"role":"admin"`, `"isAdmin":true`, `"verified":true`, `"balance":9999`). Si las
  acepta y persisten → mass assignment.

## API4 — Consumo de recursos sin límite
Falta de rate limiting / paginación. Pide `?limit=1000000`, listados sin tope, o repite
una operación costosa. Observa si no hay 429 ni límites. No lo conviertas en DoS: basta
demostrar la ausencia de control con pocas peticiones.

## API5 — BFLA (Broken Function Level Authorization)
Autorización por FUNCIÓN: con sesión de usuario normal llama a funciones de admin
(`POST /api/admin/...`, `DELETE /api/users/{id}`, cambiar roles). Prueba también
métodos no previstos (PUT/DELETE/PATCH) sobre recursos que solo deberían leerse.

## API6 — Acceso sin restricción a flujos de negocio sensibles
Flujos que, automatizados, causan daño: comprar stock limitado, crear cuentas en masa,
reservar todo el inventario. Relación directa con el playbook de lógica y con race
conditions. Demuéstralo con pocas iteraciones.

## API7 — SSRF
Parámetros que reciben una URL o un recurso remoto (`url=`, `callback=`, `webhook=`,
`image=`, importadores). Prueba apuntar a `http://127.0.0.1`, `http://localhost`,
`http://169.254.169.254/latest/meta-data/` (metadata cloud). Si responde contenido
interno o tarda distinto → SSRF. NO te quedes ahí: ESCÁLALO hasta las credenciales del
IAM role vía el metadata (ver playbook de escalado-impacto, cadena "SSRF → credenciales
cloud"). Un SSRF que llega al metadata y devuelve credenciales es Crítico, no Medio.
Recupera la credencial como evidencia (recorta el secret) pero NO la uses para dañar.

## API8 — Misconfiguración
CORS permisivo (`Access-Control-Allow-Origin: *` con credenciales), verbos HTTP de más,
errores con stacktrace, `OPTIONS`/`TRACE` habilitados, cabeceras de seguridad ausentes.

## API9 — Inventario impropio (shadow/old APIs)
Versiones antiguas expuestas (`/api/v1` junto a `/v2`), entornos `dev/staging/debug`,
documentación abierta (`/swagger`, `/openapi.json`, `/graphql` con introspección).
Enumera y prueba si las versiones viejas saltan controles nuevos.

## API10 — Consumo inseguro de APIs de terceros
Si la app integra APIs externas, revisa si confía ciegamente en sus respuestas
(redirecciones, datos sin validar). Normalmente se razona, no se explota.

## Reporte
Cada hallazgo con su categoría APIx:2023, el request crudo (base vs abuso) y el impacto.
BOLA y BFLA son los que más puntúan: priorízalos.
