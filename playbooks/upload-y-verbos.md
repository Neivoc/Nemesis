# Playbook · Subida de ficheros + manipulación de verbos HTTP

Dos clases que un escáner cubre mal y que hay que probar con criterio en la PRIMERA pasada.
Herramienta: `http` vía run-tool.sh (`-F` para multipart, `-X` para el método, `-H` cabeceras).
Siempre en scope; DEMUESTRA el impacto, no destruyas datos reales.

## A. Subida arbitraria de ficheros (A04/A08:2021, puede escalar a A03/RCE)
### ¿Dónde hay upload?
Adjuntos del chatbot, avatar/foto de perfil, import de CSV/XML/JSON, "subir documento",
editores con imágenes, endpoints de API que aceptan `multipart/form-data` o base64 en el body.
Lee el JS del front para encontrar el endpoint y los campos reales.

### Qué validar y cómo evadir (sube de nivel según lo que filtre)
1. **Tipo/extensión**: si solo acepta imágenes, intenta subir ejecutable del lado servidor
   (.php/.phtml/.jsp/.aspx según stack) con bypass: doble extensión (`shell.php.jpg`),
   mayúsculas (`.PhP`), extensiones alternativas, carácter nul/espacio/`;` final, `.`.
2. **Content-Type**: falsifica `Content-Type: image/png` aunque el contenido sea código.
3. **Magic bytes**: antepón una cabecera de imagen válida (p.ej. `GIF89a`) al payload para pasar
   validación por firma.
4. **Nombre con path traversal**: `../../ruta/fichero` en el filename → escritura fuera del
   directorio previsto o **sobrescritura** de ficheros (config, .htaccess, otro usuario).
5. **Ficheros peligrosos aunque "no ejecutables"**:
   - **SVG/HTML** → XSS almacenado (se sirve y ejecuta en el navegador de la víctima).
   - **XML/DOCX/XLSX/SVG** → **XXE** (lee ficheros locales / SSRF; ver avanzados.md).
   - **ZIP/tar** → zip-slip (path traversal al descomprimir).
6. **Dónde aterriza**: tras subir, averigua la URL del fichero y pídela. Si es accesible y,
   para código servidor, se EJECUTA → **RCE** (demuéstralo con un comando inocuo, p.ej. `id`).
   Si no ejecuta pero se sirve (SVG/HTML) → XSS almacenado. Reporta el impacto real alcanzado.
7. **Límites y DoS**: tamaño/cantidad sin límite = nota de abuso (no lo explotes floodeando).

## B. Verb tampering / manipulación del método HTTP (A01/A05:2021)
La idea: muchos controles de acceso o filtros se aplican SOLO a ciertos métodos. Cambiar el
verbo puede saltarse autorización, WAFs o lógica.
1. **Método alternativo en un endpoint protegido**: si `GET /admin/x` da 403, prueba `POST`,
   `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS` e incluso un método **arbitrario** (`FOO`): a
   veces el servidor "falla abierto" y procesa la petición saltándose el chequeo ligado a GET.
2. **Cabeceras de override** (cuando un proxy/WAF filtra por método): `X-HTTP-Method-Override`,
   `X-HTTP-Method`, `X-Method-Override`, `_method` como parámetro. El front puede bloquear
   `DELETE` pero el backend respetar `POST + X-HTTP-Method-Override: DELETE`.
3. **OPTIONS / métodos permitidos**: `OPTIONS` revela `Allow:` → métodos inesperados activos.
4. **WebDAV**: si está activo, `PUT` puede permitir **subir** un fichero directamente al servidor
   (se solapa con la sección A → posible RCE). Prueba `PUT /ruta/test.txt` con cuerpo inocuo.
5. **Bypass de autorización por método**: un endpoint que exige rol admin para `POST` pero no
   valida en `PUT`/`PATCH` → modifica recursos sin permiso (encadena con IDOR/BOLA).
Cuidado ético: `DELETE`/`PUT` pueden ser destructivos. Úsalos contra recursos de PRUEBA que
tú hayas creado o de forma que no borres/alteres datos reales; si el único modo de probarlo
fuera destructivo, descríbelo razonado en vez de ejecutarlo.

## Reporte
Para cada hallazgo: endpoint y método/campo exacto, el bypass que funcionó, dónde aterrizó el
fichero o qué control se saltó, evidencia (petición/respuesta en crudo) e impacto final
demostrado (RCE / XSS almacenado / escritura o borrado no autorizado / bypass de acceso).
Mapea a su categoría OWASP.
