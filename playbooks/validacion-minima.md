# Playbook · Validación MÍNIMA — confirmar antes de reportar

Regla transversal y OBLIGATORIA. **Ninguna vulnerabilidad entra en la tabla de hallazgos sin
que TÚ la hayas CONFIRMADO** ejecutando la prueba mínima necesaria, no destructiva. No reportes
"posible", "probable" ni "parece": o lo demuestras, o no va en la tabla.

Este playbook es el paso ANTERIOR a `escalado-impacto.md`: aquí **confirmas que la vuln es real
con la mínima prueba**; allí, una vez confirmada, persigues el **máximo impacto**. Primero
confirmar, luego escalar.

## Doctrina (3 reglas)

1. **Mínimo suficiente y párate.** Haz lo justo que lo pruebe y detente ahí. Si un RCE se confirma
   con `id`, no hace falta nada más: pega la salida y sigue con el escalado de impacto, no con más
   comandos "por probar".
2. **Escala el MÉTODO de prueba solo si no concluye.** Si la prueba mínima no es concluyente
   (p.ej. la inyección es ciega: no hay eco), sube un escalón de *técnica de confirmación* —no de
   daño— hasta que quede confirmado, y en cuanto lo esté, para. La escalera general es:
   **eco directo → diferencia observable (código/tamaño) → tiempo (sleep repetido 2-3x) → OOB
   (callback fuera de banda)**.
3. **No confíes en el "detectado" de un escáner.** `dalfox`, `nuclei`, etc. dan **candidatos**, no
   hallazgos. Un candidato de escáner se CONFIRMA a mano antes de reportarlo. (El XSS que marcó
   dalfox y resultó falso positivo en el navegador del operador salió de saltarse esto.)

## Qué va y qué no va en el informe

- **Confirmado** → tabla de hallazgos, con la PoC mínima (request + evidencia de la confirmación).
- **Candidato sin confirmar** → NO va en la tabla. Va aparte como "Candidatos sin confirmar" (o en
  'Limitaciones' si algo externo te impidió cerrarlo), diciendo QUÉ probaste, por qué quedó sin
  confirmar y QUÉ faltaría para cerrarlo. Es honesto y evita falsos positivos.

## Prueba mínima por clase

### RCE / Inyección de comandos
- **Mínima:** inyecta `id` (o `whoami; hostname`). Si la respuesta trae `uid=.../gid=...` o el
  hostname, **confirmado** — para ahí.
- **Si es ciega (no hay eco):** diferencia con `expr 7 \* 7` reflejado si lo hubiera; si no,
  **tiempo**: `; sleep 5` (o `& ping -c 5 127.0.0.1`) y confirma que la respuesta tarda ~5s,
  repitiendo 2-3 veces para descartar latencia. Si tampoco, **OOB**: provoca una petición saliente
  a un recolector que controles y confírmala. Nunca comandos destructivos (`rm`, escritura, fork
  bombs); `id`/`sleep` bastan.

### XSS  (clave — aquí nacen los falsos positivos)
**REFLEJO NO ES EJECUCIÓN.** Que tu cadena aparezca en la respuesta NO es XSS.
1. Inyecta un canario único con metacaracteres que rompan contexto, p.ej.
   `cq9z8<svg/onload=1>"'` o `"><img src=x onerror=1>`.
2. Recupera la respuesta y comprueba **cómo** vuelven los metacaracteres:
   - Si vuelven **codificados/escapados** (`&lt;`, `&gt;`, `&quot;`, `&#x27;`) o fuera de un
     contexto que ejecute → **FALSO POSITIVO**: descártalo, no lo reportes como XSS.
   - Si vuelven **sin codificar** y en un contexto que **ejecuta** (nodo HTML, atributo sin
     comillas, `<script>`, manejador de evento, `href=javascript:`) → es un candidato FUERTE.
3. **Confirmación de ejecución:**
   - **Con navegador** (Playwright MCP activo): renderiza la URL/acción, y confirma que el payload
     **EJECUTA** de verdad (p.ej. un `onerror`/`onload` que dispara un callback o cambia el DOM de
     forma observable). Solo entonces es XSS **confirmado**.
   - **Sin navegador:** NO declares XSS confirmado. Repórtalo como *"reflejado en contexto
     ejecutable, ejecución no verificada en navegador"* y deja la verificación como **PENDIENTE en
     'Limitaciones'**. Distingue claro reflejado vs. DOM vs. almacenado.
4. Para **XSS almacenado**, además confirma la **persistencia**: guarda el payload, vuelve a cargar
   la vista (idealmente en otra sesión) y comprueba que sigue y ejecuta. Ese es el de alto impacto.

### SQLi / NoSQLi
- **Booleana:** `' AND 1=1-- -` vs `' AND 1=2-- -` deben dar respuestas **consistentemente
  distintas**. Una sola diferencia casual no basta: repite.
- **Por error:** `'` / `"` / `)` que devuelvan un error SQL del motor.
- **Ciega por tiempo:** `' AND SLEEP(4)-- -` (MySQL) / `'||pg_sleep(4)--` (PG), confirma el retardo
  2-3 veces. (Ver también `inyeccion-y-validacion.md`.) NO exfiltración masiva para confirmar: con
  la diferencia/tiempo basta para el hallazgo.

### SSRF
- **Mínima:** haz que el servidor pida una URL que controles (OOB) y confirma el callback; o que lea
  un recurso interno cuya respuesta sea **distinta** de la de un host externo. Que "acepta una URL"
  no basta: confirma que **la busca de verdad**.

### LFI / Path traversal
- **Mínima:** lee un fichero benigno conocido (`/etc/passwd`, `/etc/hostname`, o un fichero propio
  de la app) y confirma su contenido en la respuesta. Un `../` que no cambia nada no es hallazgo.

### IDOR / BOLA
- **Mínima:** con tu sesión, accede a un objeto por id que **no es tuyo** y confirma que devuelve
  datos de otro usuario (un solo request que lo pruebe). No hace falta recorrer miles de ids para
  confirmar que existe; uno ajeno basta.

### Open redirect
- **Mínima:** confirma un `3xx` con `Location:` hacia un dominio **externo** que tú pusiste. Si el
  valor se refleja pero no redirige, no es open redirect.

### Subida de ficheros → ejecución
- **Mínima:** sube un fichero inocuo que, al invocarse, ejecute algo trivial (`<?php echo 'id:',
  shell_exec('id'); ?>` o equivalente) y confirma la **ejecución** pidiendo esa ruta. Subir no es
  RCE; **ejecutar** sí.

## Límite ético
Validar = demostrar que la vuln es real con la mínima huella. Sin daño: `id`/`sleep`, no borrar,
no exfiltrar en masa, no floods. Si el siguiente paso de confirmación fuera destructivo, descríbelo
razonado en vez de hacerlo.
