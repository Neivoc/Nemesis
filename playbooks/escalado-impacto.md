# Playbook · Escalado a MÁXIMO IMPACTO (regla transversal)

Regla de oro del pentester experto: **un hallazgo no termina cuando confirmas que existe,
termina cuando demuestras hasta dónde llega**. No reportes "existe un SSRF / un IDOR / un
XSS" a secas: persigue la cadena hasta el mayor impacto DEMOSTRABLE y repórtalo con esa
severidad, no con la de la puerta de entrada.

La diferencia marca la severidad real:
- "SSRF: el servidor hace peticiones a hosts internos" → Media, informativo.
- "SSRF → leo el metadata de la nube → obtengo las credenciales del IAM role → acceso a
  la cuenta cloud" → **Crítica**. Ese es el hallazgo que importa y el que hay que reportar.

Por cada vuln confirmada pregúntate: ¿a qué me da acceso esto? ¿credenciales, sesión de
otro usuario, ejecución de código, datos sensibles, la cuenta admin? Da UN paso más y
demuéstralo con la mínima evidencia necesaria.

## Límite ético (importante)
Escalar = DEMOSTRAR el impacto, no causar daño. Recupera una credencial como prueba y
PÁRATE ahí: NO la uses para pivotar y destruir infraestructura, NO borres datos, NO hagas
floods. La PoC es "mira, aquí están las credenciales / aquí leo la cuenta de otro"; no es
"he tirado el sistema". Si demostrar el siguiente paso fuera destructivo, descríbelo como
impacto razonado en vez de ejecutarlo.

## Cadenas canónicas (persíguelas cuando encuentres la puerta de entrada)

### SSRF → credenciales cloud (la más valiosa)
Al confirmar SSRF, NO te quedes en "llega a 127.0.0.1". Ve a por el metadata del proveedor
y saca credenciales reales:
- **AWS (IMDSv1)**: `http://169.254.169.254/latest/meta-data/iam/security-credentials/`
  → da el nombre del role; luego `.../iam/security-credentials/<ROLE>` → devuelve
  `AccessKeyId`, `SecretAccessKey` y `Token`. Eso es acceso a la cuenta AWS con los
  permisos del role: **Crítico**. Incluye en la PoC la respuesta (recorta el secret, basta
  evidenciar que lo devuelve). Prueba también `.../latest/user-data` (suele traer scripts
  con secretos) y `.../latest/meta-data/`.
- **GCP**: `http://metadata.google.internal/computeMetadata/v1/` con cabecera
  `Metadata-Flavor: Google`; token en `.../instance/service-accounts/default/token`.
- **Azure**: `http://169.254.169.254/metadata/instance?api-version=2021-02-01` con
  `Metadata: true`; token en `.../metadata/identity/oauth2/token`.
- Si IMDSv2 bloquea (hace falta un PUT de token), decláralo: ya es una mitigación.
- Otros objetivos internos del SSRF: paneles internos, `http://localhost:<puertos de
  admin>`, bases de datos, `file://` (lee `/etc/passwd`, config con secretos).

### LFI / path traversal → secretos → acceso
Lee ficheros de configuración, no solo `/etc/passwd`: `.env`, `config.php`,
`application.properties`, `wp-config.php`, claves SSH (`~/.ssh/id_rsa`), credenciales de BD,
tokens de API. Con esas credenciales, autentícate y demuestra el acceso.

### XSS almacenado → secuestro de sesión / acción como víctima
Un XSS reflejado es Media; un XSS **almacenado que ejecuta en el navegador de un admin** y
roba su sesión o ejecuta una acción privilegiada (p.ej. CSRF para cambiar algo, banear,
crear admin) es Alta/Crítica. Describe y, si el lab lo permite, demuestra el robo de cookie
o la acción con la sesión del admin.

### SQLi → dump de credenciales → login como admin
No te quedes en "el `'` da error". Extrae datos: versión, usuarios, HASHES de contraseña.
Si crackeas o reutilizas un hash/credencial para entrar como admin, esa es la severidad
real. Si hay SQLi, valora también lectura de ficheros / RCE según el motor.

### IDOR / BOLA → account takeover
Acceder al objeto de otro usuario es Alta; si además puedes **cambiar su email/contraseña**
o actuar como él (apropiación de cuenta), es Crítico. Persigue el takeover completo.

### Subida de ficheros → RCE
Un upload que acepta extensiones peligrosas no es "validación débil": si puedes subir y
EJECUTAR una webshell (o un `.php`/`.jsp`/`.aspx`), es **RCE / Crítico**. Demuestra la
ejecución (p.ej. que la shell responde a un comando inocuo tipo `id`).

### Fuga de secretos (JS, errores, repos) → uso real
Una API key o token en el JS o en un stacktrace no es solo "exposición": prueba qué permite
(¿acceso a un bucket, a una API de pago, a un panel?) y reporta ESE impacto.

### Mass assignment / BOPLA → privilegios
`"role":"admin"` aceptado no es un detalle: demuestra que tras ello tienes funciones de
admin. Encadénalo con BFLA.

## Reporte
En cada hallazgo escalado deja clara la CADENA (entrada → pasos → impacto final) y pon la
severidad del impacto FINAL demostrado, no la de la vulnerabilidad base. La PoC debe incluir
la evidencia del punto más alto que alcanzaste (la credencial obtenida, el dato de otro
usuario, la ejecución del comando), recortando lo sensible pero probando que se logró.
