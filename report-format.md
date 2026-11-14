# Formato del informe

El informe tiene esta estructura, en este orden:

1. **Resumen ejecutivo** — un párrafo breve en prosa clara: alcance evaluado, postura
   general de seguridad y los riesgos más importantes encontrados, sin tecnicismos.
2. **Resumen de vulnerabilidades** — una tabla con todos los hallazgos, ordenados de
   mayor a menor severidad, con estas columnas: Nº, Título, Severidad, OWASP. Ejemplo:

   | Nº | Título | Severidad | OWASP |
   |----|--------|-----------|-------|
   | 1  | Inyección SQL en el parámetro id | Alta | A03:2021 / API1:2023 |
   | 2  | Cabeceras de seguridad ausentes | Media | A05:2021 |

3. **Hallazgos detallados** — cada hallazgo con la plantilla de abajo, uno detrás de
   otro, en el MISMO orden que la tabla (de mayor a menor severidad). La numeración de
   los hallazgos coincide con la columna Nº de la tabla.
4. **Limitaciones** — SOLO si algo impidió evaluar a fondo alguna parte. Documenta de
   forma puntual cualquier bloqueo que te frenó: bloqueo de IP tras varios intentos,
   rate-limiting o 429, bloqueo de un WAF que no pudiste evadir, captcha, caída del
   endpoint, falta de credenciales, o agotamiento de presupuesto. Di QUÉ prueba quedó
   sin completar, POR QUÉ (el síntoma observado: p.ej. "a partir del intento N el host
   devolvió 403 a todo durante X") y QUÉ haría falta para retomarla. Esto evita dar por
   "seguro" lo que en realidad no se pudo probar. Si no hubo limitaciones, omite la sección.

## Reglas de redacción

Escribe en prosa clara y directa. Redacta frases completas en lugar de listas con
guiones. No uses guiones como viñetas y evita los paréntesis salvo cuando sean
imprescindibles. Sé puntual: cada sección dice lo justo, sin relleno. No inventes
nada que no esté respaldado por la evidencia recogida.

## Plantilla por hallazgo

Usa exactamente estos encabezados para cada hallazgo:

### Título

Un título claro que nombre la vulnerabilidad y, si aporta, el componente. Ejemplo:
"Inyección SQL en el parámetro id del listado de usuarios".

### Severidad y CVSS 3.1

Indica la severidad en una palabra y el CVSS 3.1 con su puntuación y su vector
completo. Ejemplo:

Severidad Alta. CVSS 3.1 8.6. Vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N

### Componente afectado

El método HTTP y la URL exacta, y el parámetro cuando aplique. Ejemplo:

GET https://app.interno.local/api/users?id=1
Parámetro id

### OWASP

La categoría OWASP a la que corresponde el hallazgo: Web Top 10 2021 (Axx:2021) y/o
API Security Top 10 2023 (APIx:2023). Ejemplo:

A01:2021 Broken Access Control / API1:2023 BOLA

### Descripción

Qué es la vulnerabilidad y por qué existe en este componente, en prosa.

### Impacto

Qué consigue un atacante y qué consecuencia tiene para el negocio o los datos. Describe el
MÁXIMO impacto que demostraste, no solo que la vulnerabilidad existe. Cuando el hallazgo es
el eslabón de una cadena, explica la cadena completa de principio a fin (entrada, pasos
intermedios y resultado final) y justifica la severidad por ese impacto final. Por ejemplo,
un SSRF no se queda en "el servidor hace peticiones internas": si a través de él obtuviste
las credenciales del IAM role desde el metadata de la nube, el impacto es el compromiso de
la cuenta cloud y la severidad es Crítica.

### Recomendación

La corrección concreta y accionable para este caso, no consejos genéricos.

### Prueba de concepto

Todos los pasos numerados para reproducir el hallazgo, de principio a fin, de forma
que otra persona pueda repetirlo sin información adicional.

1. Primer paso.
2. Segundo paso.
3. Resultado observado que confirma la vulnerabilidad.

Cuando haya tráfico HTTP, represéntalo en crudo dentro de un bloque de código, al
estilo de Burp Suite, con la petición y la respuesta relevante.

Petición:

```http
GET /api/users?id=1 HTTP/1.1
Host: app.interno.local
User-Agent: pentest
Accept: */*
```

Respuesta relevante:

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"id":1,"email":"victima@interno.local","rol":"admin"}
```

Para cualquier otro contenido elige la representación más adecuada y legible, por
ejemplo un bloque de código para comandos o payloads, o una tabla si comparas
valores. Prioriza siempre la claridad y que la PoC sea replicable.
