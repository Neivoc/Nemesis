# Playbook · Clases avanzadas / especializadas

Clases que requieren criterio y que un escáner no cubre bien. Pruébalas CUANDO el contexto
lo justifique (no a ciegas) y SIEMPRE con 'http'/'replay'. Mapea cada hallazgo a su OWASP y
escala al máximo impacto (ver escalado-impacto.md).

## SSTI — Server-Side Template Injection (A03:2021)
Cuando un input se refleja en una página renderizada por el servidor (nombres, asuntos,
plantillas de email, generadores de PDF). Detecta con payloads polimórficos:
`${7*7}` `{{7*7}}` `#{7*7}` `<%= 7*7 %>` `${{7*7}}` `{{7*'7'}}`. Si devuelve `49` (o
`7777777`), hay evaluación. Identifica el motor por la respuesta a payloads específicos
(Jinja2 `{{config}}`/`{{self}}`, Twig `{{_self}}`, Freemarker `<#assign>`, Velocity,
ERB `<%= %>`). Escala a **RCE** por el gadget del motor (p.ej. Jinja2
`{{ ''.__class__.__mro__[1].__subclasses__() }}` → ejecución). Demuestra con un comando
inocuo (`id`); no destruyas.

## GraphQL (API8/API9:2023)
Si hay `/graphql`, `/graphiql`, `/v1/graphql` o el front hace POST con `query`:
- **Introspección**: `{"query":"{__schema{types{name fields{name}}}}"}`. Si responde, tienes
  todo el esquema → úsalo para dirigir el resto.
- **BOLA/BFLA vía nodos**: pide objetos de otros IDs y mutaciones privilegiadas que la UI no
  ofrece (el esquema las revela aunque el front no las use).
- **Inyección**: los argumentos pueden llegar a SQL/NoSQL igual que en REST.
- **Batching / alias para saltar rate-limit o fuerza bruta**: múltiples operaciones/aliases
  en una sola petición (p.ej. muchos `login` con alias) evitan contadores por request.
- **DoS por anidación/consulta cíclica**: señala la ausencia de límites de profundidad/coste
  SIN tumbar el servicio (una consulta anidada moderada basta como evidencia).

## Deserialización insegura (A08:2021)
Busca blobs serializados en cookies, parámetros o cuerpos: Java (base64 que empieza por
`rO0` / bytes `ac ed 00 05`), PHP (`O:8:"stdClass":...`), Python pickle, .NET
(`AAEAAAD...`), Node (`node-serialize`, `_$$ND_FUNC$$_`), Ruby Marshal. Si el servidor los
deserializa sin verificar, puede haber **RCE**. Señálalo como alto impacto; demuéstralo de
forma mínima y NO lances cadenas destructivas.

## Prototype Pollution (Node/JS) (A08/A03)
En apps Node que mezclan objetos de entrada: inyecta `__proto__`, `constructor.prototype` en
JSON o query (`?__proto__[admin]=true`, `{"__proto__":{"isAdmin":true}}`). Comprueba si
contamina propiedades globales y encadénalo a bypass de autorización o, con un gadget, a RCE.

## JWT avanzado (A02/A07:2021)
Si usa JWT (tool `jwt`):
- **`alg:none`**: quita la firma y pon `"alg":"none"` → ¿lo acepta?
- **Confusión de algoritmo RS256→HS256**: firma con HS256 usando la clave PÚBLICA como
  secreto → si el server valida con la pública como HMAC, forjas tokens.
- **Secreto débil**: intenta crackear la firma HS256 (clave corta/diccionario) → forja.
- **`kid` injection / path traversal**: manipula el header `kid` para apuntar a un fichero
  conocido o inyectar SQL.
- **`jku`/`x5u`**: si el token referencia una URL de claves, apunta a una controlada por ti
  (se solapa con SSRF). Verifica si confía en ella.
Escala a **suplantación de admin** forjando un token con `role/admin` elevado.

## Web Cache Poisoning / Cache Deception (A05:2021)
- **Poisoning**: encuentra entradas NO incluidas en la clave de caché (cabeceras como
  `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Host`) que SÍ se reflejan en la respuesta.
  Si una respuesta envenenada se cachea y la sirve a otros → impacto (XSS/redirect masivo).
  Demuestra con una cabecera de prueba inocua; NO envenenes recursos de uso real.
- **Deception**: pide `/perfil/foo.css` (o `.js`) sobre una página sensible; si el server
  sirve el contenido privado y el proxy lo cachea como estático, un atacante lo recupera.

## XXE — XML External Entity (A05/A03)
Si acepta XML (SOAP, `Content-Type: application/xml`, import de ficheros, SVG): inyecta una
entidad externa que lea un fichero local (`file:///etc/passwd`) o haga una petición interna
(encadena con SSRF). Prueba también OOB si no hay reflexión directa. Escala a lectura de
secretos (config, claves).

## HTTP Request Smuggling (A05) — con cuidado
Solo si hay cadena de proxies/CDN. Discrepancias `Content-Length` vs `Transfer-Encoding`
(CL.TE / TE.CL). Es delicado y puede afectar a otros usuarios: limítate a EVIDENCIAR la
discrepancia (p.ej. respuesta desincronizada en tu propia sesión), NUNCA a envenenar tráfico
ajeno. Si el riesgo de afectar a terceros es real, descríbelo razonado en vez de ejecutarlo.

## Reporte
Cada hallazgo con su categoría OWASP, la petición/respuesta que lo evidencia (recortada) y
el impacto final demostrado. Prioriza los que escalan a RCE, suplantación o fuga de secretos.
