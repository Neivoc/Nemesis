# Playbook · XSS a fondo (escalado por niveles) + WAF

Objetivo: no quedarte en "parece reflejado", sino SUBIR DE NIVEL hasta demostrar ejecución
real y el impacto, y hacerlo aunque haya un WAF delante. Hazlo en la PRIMERA pasada.

## 0. Antes de nada: ¿hay WAF?
Fingerprint con `wafw00f` (vía run-tool.sh). Si hay WAF, NO abandones: cambia de táctica
(ver §4). Observa también el comportamiento: 403/406/429 súbito, respuesta "scrubbed",
desconexión al enviar `<script>` → señales de filtrado que condicionan los payloads.

## 1. Mapea los puntos de entrada y su CONTEXTO
Cada parámetro reflejado tiene un contexto, y el payload depende de él:
- **HTML body** → `<svg onload=...>`, `<img src=x onerror=...>`.
- **Atributo** (`value="..."`) → romper el atributo: `" onmouseover=... x="`.
- **Dentro de `<script>`** → cerrar cadena/comentario: `';alert(1)//`.
- **URL/href** → `javascript:` scheme.
- **JSON reflejado en el DOM** → encadena con DOM-XSS (sinks: innerHTML, document.write,
  eval, `location`, `.src`). Lee el JS del front para encontrar source→sink.
Usa un marcador único e inocuo (p.ej. `zqxj123`) para ver DÓNDE y CÓMO se refleja antes de
disparar payloads.

## 2. Escalera de confirmación (sube de nivel, no te quedes abajo)
1. **Reflejo**: el marcador aparece sin codificar en la respuesta (con `http`).
2. **Inyección de markup**: logras meter una etiqueta/atributo (se rompe el contexto).
3. **Ejecución**: el JS corre DE VERDAD. Confírmalo en el NAVEGADOR (Playwright MCP), no por
   el reflejo: usa un payload-sentinela sin `alert()` bloqueante, p.ej.
   `"><img src=x onerror="document.title='XSSOK-zqxj'">` y comprueba que el título cambió,
   o escribe en un elemento del DOM y léelo. (alert()/confirm() bloquean el headless: evítalos.)
4. **Persistencia**: si el input se guarda (perfil, comentario, nombre, mensaje de chat),
   vuelve a cargar la página como OTRO contexto/usuario y verifica que ejecuta → **XSS
   almacenado**, mucho más grave.
5. **Impacto** (ver escalado-impacto.md): captura la cookie de sesión o un token del
   `localStorage` como PoC (recórtalo), demuestra acción como la víctima (p.ej. cambiar su
   correo vía la propia API con su sesión). Si hay panel admin, el objetivo es la sesión admin.
   DEMUESTRA, no abuses: no robes datos reales masivos ni pivotees de forma destructiva.

## 3. DOM-XSS (requiere navegador sí o sí)
Búscalo leyendo el JS: `location.hash`/`search`/`referrer`/`postMessage` → sink peligroso.
Reprodúcelo cargando la URL con el payload en el navegador y observando la ejecución. `dalfox`
puede ayudar a detectar, pero la CONFIRMACIÓN de DOM/almacenado va por el navegador.

## 4. Hay WAF: el objetivo es CONFIRMAR la vuln, no "intentar un bypass"
Regla: un WAF NO es un veredicto de "no vulnerable", es un obstáculo. Tu meta es cumplir el
objetivo (demostrar la ejecución/impacto) EVADIENDO el filtro. Empieza por lo simple y, si no
basta, ESCALA a las técnicas más sofisticadas que el caso requiera — de forma dirigida (según
lo que el WAF filtra y el contexto de reflexión), nunca a fuerza bruta ciega ni floodeando.
No te detengas en el primer 403: itera el vector. Solo si, tras agotar las técnicas razonables,
el WAF realmente impide la prueba, decláralo en 'Limitaciones' (qué probaste y qué resistió).

### Nivel 1 — ofuscación básica dirigida
Sube de nivel según lo que filtra:
- **Variación de caso/etiqueta**: `<sCrIpt>`, etiquetas menos comunes (`<details open ontoggle=>`,
  `<marquee onstart=>`, `<video><source onerror=>`).
- **Sin paréntesis / sin comillas**: `onerror=alert\`1\``, `onerror=self['al'+'ert'](1)`.
- **Codificación/entidades**: HTML entities, `&#x6a;`, codificación de URL doble, unicode.
- **Ofuscación de evento**: handlers raros (`onpointerenter`, `onanimationstart` + CSS).
- **Separadores/espacios raros**: `/`, `\x09`, `\x0c`, `\x0d` entre atributos.
- **Polyglots** como sonda rápida de contexto (uno que vale en varios contextos a la vez).
- **Origen del filtrado**: si el WAF filtra por el cuerpo, prueba otros parámetros/cabeceras
  (p.ej. reflejo vía `Referer`, `User-Agent`, o parámetros que la UI no expone pero el JS sí usa).

### Nivel 2 — técnicas sofisticadas (cuando el nivel 1 no basta)
Aplícalas con criterio, según el WAF y el contexto; combínalas:
- **mXSS (mutation XSS)**: payloads que son inertes al pasar el filtro pero que el parser del
  navegador MUTA a algo ejecutable al reserializar (típico en sanitizadores que normalizan
  HTML, p.ej. dentro de `<svg>`/`<math>`/`<noscript>`/`<template>` o con comillas/entidades
  que el DOM reinterpreta). Es la vía reina contra sanitizadores del lado cliente.
- **Confusión de charset / normalización**: fuerza una interpretación distinta (p.ej. caracteres
  overlong/unicode que normalizan a `<` `>` `"` tras el WAF, fullwidth, `ſ`→s), o cambia el
  `Content-Type`/charset si el endpoint lo permite.
- **HTTP Parameter Pollution**: duplica el parámetro (`?q=A&q=B`) para que WAF y app lean valores
  distintos y el payload llegue partido/entero según el backend.
- **Fragmentación del payload**: reparte el vector entre varios parámetros/campos que luego se
  concatenan en la misma respuesta, de modo que ninguno por separado dispara la firma.
- **Normalización de ruta/encoding**: doble/triple URL-encode, `%00`, encoding mixto, para que
  el WAF decodifique distinto que el origen.
- **Gadgets del framework / dangling markup**: si no puedes ejecutar JS directo, roba datos con
  markup colgante (`<img src='//TU-ENDPOINT-EN-SCOPE?`) o abusa de gadgets de la propia app
  (plantillas, JSONP, `srcdoc`). Si hay CSP, busca su punto débil (origen permitido, `unsafe-eval`,
  JSONP whitelisted) en lugar de insistir con un inline que la CSP bloquea.
- **Evasión a nivel de transporte** (si hay CDN/proxy delante y SOLO como evidencia controlada):
  discrepancias de parsing (ver request smuggling en avanzados.md) pueden hacer que el payload
  no pase por el WAF. Úsalo con el cuidado de ese playbook (no afectar a terceros).
- **Ritmo y rotación**: baja la cadencia y varía User-Agent/cabeceras si el bloqueo es por
  reputación/rate, para no quemar la IP antes de confirmar (ver 'Limitaciones' si aun así bloquea).

Documenta el WAF detectado y qué bypass funcionó (o qué resistió, también es un dato). Mantente
SIEMPRE en scope: el endpoint de exfiltración de una PoC debe ser el propio target en scope.

## Reporte
Para cada XSS: contexto, parámetro, payload FINAL que ejecuta, nivel alcanzado (reflejado/
almacenado/DOM), evidencia de EJECUCIÓN en navegador (título/DOM alterado o cookie obtenida),
WAF presente y bypass usado, y el impacto demostrado. Severidad = la del impacto final.
Mapea a A03:2021 (Inyección) y, si es vía chatbot, también a LLM/MCP si aplica.
