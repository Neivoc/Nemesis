# Playbook · MAPA MAESTRO de tipos de ataque (checklist de cobertura)

Recórrelo como CHECKLIST en la primera pasada. No todo aplica a cada target: prueba lo que el
contexto justifique, pero NO descartes una clase sin haber mirado si aplica. Cada línea lleva su
mapeo OWASP y el playbook con el "cómo". Objetivo: cobertura completa en una sola corrida.

ESTA LISTA ES EL PISO, NO EL TECHO. Es imposible enumerar todo. Eres un pentester experto:
identifica la tecnología concreta, la lógica de negocio y la superficie PROPIA de este target y
DISEÑA pruebas que no estén aquí si el contexto lo pide (vulnerabilidades encadenadas, abusos de
lógica únicos de la app, combinaciones novedosas). La checklist garantiza que no se te escapen las
clases conocidas; tu criterio es el que encuentra lo que no está en ninguna lista.

## 1. Inyección (A03:2021 · API muchas) → inyeccion-y-validacion.md, avanzados.md
- SQLi: clásica, ciega (booleana/tiempo), basada en error, OOB, y **second-order**.
- NoSQLi (Mongo/operadores `$`), LDAP, XPath, injection en ORM.
- Inyección de comandos del SO (RCE directa).
- SSTI (plantillas server-side) → RCE por el gadget del motor.
- XXE (XML/SOAP/SVG/DOCX) → lectura de ficheros / SSRF.
- CRLF / HTTP response splitting, **Host header injection**, inyección en cabeceras/email.
- GraphQL injection y abuso (introspección, batching, DoS por anidación).

## 2. Cross-Site Scripting (A03) → xss-waf.md
- Reflejado, Almacenado, **DOM-based**, **mXSS** (mutación), blind XSS.
- Confirmación de EJECUCIÓN en navegador; escalado a sesión/impacto; evasión de WAF.

## 3. Control de acceso roto (A01 · API1/API3/API5) → logica-y-flujos.md, upload-y-verbos.md, api-top10.md
- IDOR / **BOLA** (objetos de otros usuarios), **BFLA** (funciones privilegiadas).
- Escalada vertical y horizontal de privilegios; forced browsing a rutas/estados.
- **Verb tampering** (métodos alternativos / cabeceras de override) → upload-y-verbos.md.
- **Bypass de 403/404/401** (normalización de ruta, cabeceras de override, método) → bypass-403-404.md.
- Path traversal / LFI / RFI (lectura de ficheros, inclusión).
- CORS mal configurado (ACAO reflejado + credenciales).
- Autorización ausente a nivel de función/campo (mass assignment, ver §8).

## 4. Fallos de autenticación (A07 · API2) → logica-y-flujos.md
- Credenciales débiles/por defecto, fuerza bruta, credential stuffing.
- Enumeración de usuarios; bypass de login (SQLi, lógica, respuesta).
- Gestión de sesión: fijación, no-rotación, cookies sin flags, tokens predecibles.
- Reset de contraseña / OTP / MFA: fugas de token, reutilización, bypass, host-header poisoning.

## 5. Fallos criptográficos (A02) → jwt en avanzados.md, skills/jwt.md, secretos
- Datos sensibles sin cifrar en tránsito/reposo; hashing débil; tokens predecibles.
- **JWT**: `alg:none`, confusión RS256→HS256, secreto débil, `kid`/`jku`.
- Secretos expuestos (trufflehog), padding oracle si aplica.

## 6. SSRF (A10 · API7) → api-top10.md, web-top10.md, escalado-impacto.md
- SSRF básico y ciego; escaneo de puertos internos.
- **Metadata cloud** (169.254.169.254 AWS / GCP / Azure) → credenciales del IAM role → cuenta.
- Esquemas: `file://`, `gopher://`, `dict://` para pivotar.

## 7. Configuración incorrecta (A05 · API8) → web-top10.md, avanzados.md, skills/cabeceras.md
- Credenciales por defecto, errores verbosos/stack traces, listado de directorios.
- Ficheros expuestos: **`.git/`**, `.env`, backups, `.DS_Store`, config, swagger/openapi.
- Paneles admin abiertos, endpoints de debug, métodos HTTP peligrosos / **WebDAV**.
- Cabeceras de seguridad ausentes; **web cache poisoning / deception**; request smuggling.

## 8. Diseño inseguro y LÓGICA DE NEGOCIO (A04 · API6) → logica-y-flujos.md, race-conditions.md, upload-y-verbos.md
- Manipulación de precio/cantidad/descuento, valores negativos, saltarse pasos del flujo.
- **Mass assignment / BOPLA** (enviar campos extra: `role`, `isAdmin`, `price`).
- **Race conditions** (TOCTOU, cupón/saldo de un solo uso) → confírmalas con `replay`.
- **Subida insegura de ficheros** → RCE / XSS almacenado → upload-y-verbos.md.
- Abuso de flujos sensibles de negocio sin límites (API6).

## 9. Componentes vulnerables (A06) → nuclei, servicios
- CVEs conocidos en librerías/servidores/paneles; versiones desactualizadas (nuclei + fingerprint).

## 10. Deserialización insegura (A08) → avanzados.md
- Blobs serializados (Java `rO0`, PHP `O:`, pickle, .NET, Node, Ruby) → RCE.
- **Prototype pollution** (Node/JS) → bypass de autorización / RCE por gadget.

## 11. Lado cliente → web-top10.md, xss-waf.md, avanzados.md
- CSRF (acciones sin token / SameSite), clickjacking, **open redirect**.
- DOM clobbering, prototype pollution del lado cliente, `postMessage` inseguro.
- WebSocket hijacking, CORS, tabnabbing, inyección CSS.

## 12. API Security Top 10 2023 → api-top10.md
- API1 BOLA · API2 Broken Auth · API3 BOPLA · API4 consumo de recursos · API5 BFLA ·
  API6 flujos de negocio sensibles · API7 SSRF · API8 misconfig · API9 inventario ·
  API10 consumo inseguro de APIs de terceros.

## 13. LLM / Chatbot Top 10 (y MCP si usa tools) → llm-top10.md, skills/llm-owasp.md
- LLM01 **prompt injection** (directa e indirecta) · LLM02/07 fuga de datos y **system prompt** ·
  LLM05 **manejo inseguro de la salida** (la respuesta del bot acaba en un sink → XSS/SQLi/RCE) ·
  LLM06 **excessive agency** (abuso de las herramientas que el bot puede invocar) ·
  LLM10 consumo ilimitado. MCP: tool poisoning, permisos excesivos, inyección vía resultados de tool.

## 14. Autenticación federada / SSO (A01/A07 · API2) → auth-federada.md
- OAuth2/OIDC: `redirect_uri` laxo, `state` ausente (CSRF login), fuga/reuso de `code`, flujo
  implícito, PKCE downgrade, `id_token` mal validado, takeover por email no verificado.
- SAML: signature wrapping (XSW), firma no verificada, XXE en SAMLResponse, replay.

## 15. Canales en tiempo real: WebSocket / SSE (A01/A03/A07) → canales-tiempo-real.md
- CSWSH (handshake sin validar `Origin`), autorización por mensaje (IDOR sobre el canal),
  inyección por el socket, `ws://` sin cifrar.

## 16. CSV / Formula injection en exports (A03) → inyeccion-csv-export.md
- Campos que controlas y acaban en un export CSV/XLSX; `=`/`+`/`-`/`@` → fórmula que ejecuta al abrir.

## Regla transversal
Por cada clase que confirmes, aplica **escalado-impacto.md**: no te quedes en "existe", llega al
impacto máximo demostrable. Lo que no puedas probar por un bloqueo, va a la sección 'Limitaciones'.
