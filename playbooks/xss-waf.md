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

## 4. Hay WAF: bypass por niveles (sin fuerza bruta ciega)
Sube de nivel de forma dirigida según lo que filtra:
- **Variación de caso/etiqueta**: `<sCrIpt>`, etiquetas menos comunes (`<details open ontoggle=>`,
  `<marquee onstart=>`, `<video><source onerror=>`).
- **Sin paréntesis / sin comillas**: `onerror=alert\`1\``, `onerror=self['al'+'ert'](1)`.
- **Codificación/entidades**: HTML entities, `&#x6a;`, codificación de URL doble, unicode.
- **Ofuscación de evento**: handlers raros (`onpointerenter`, `onanimationstart` + CSS).
- **Separadores/espacios raros**: `/`, `\x09`, `\x0c`, `\x0d` entre atributos.
- **Polyglots** como sonda rápida de contexto (uno que vale en varios contextos a la vez).
- **Origen del filtrado**: si el WAF filtra por el cuerpo, prueba otros parámetros/cabeceras
  (p.ej. reflejo vía `Referer`, `User-Agent`, o parámetros que la UI no expone pero el JS sí usa).
Documenta el WAF detectado y qué bypass funcionó (o que resistió, también es un dato).

## Reporte
Para cada XSS: contexto, parámetro, payload FINAL que ejecuta, nivel alcanzado (reflejado/
almacenado/DOM), evidencia de EJECUCIÓN en navegador (título/DOM alterado o cookie obtenida),
WAF presente y bypass usado, y el impacto demostrado. Severidad = la del impacto final.
Mapea a A03:2021 (Inyección) y, si es vía chatbot, también a LLM/MCP si aplica.
