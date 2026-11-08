# Playbook · OWASP Web Top 10 (2021) — cobertura activa

Checklist para que el agente cubra el Top 10 web de punta a punta. Los escáneres
(nuclei, dalfox) tapan parte; aquí van las pruebas con criterio que faltan. Mapea cada
hallazgo a su "Axx:2021".

## A01 — Broken Access Control
Ver playbooks de lógica (IDOR, autorización vertical/horizontal) y API (BOLA/BFLA).
Añade: forced browsing a rutas protegidas, cambiar `role`/`userId` en peticiones,
directory listing, acceso a `/admin`, `/.git/`, `/backup`.

## A02 — Fallos criptográficos
Datos sensibles por HTTP, cookies sin `Secure`/`HttpOnly`, JWT débiles (tool `jwt`),
TLS flojo (tool `testssl` si no está excluido). Secretos en JS (faceta `secretos`).

## A03 — Inyección
SQLi/NoSQLi/comandos → playbook de inyección. Añade **XSS** (dalfox + prueba manual
reflejado/almacenado/DOM), **SSTI** (`{{7*7}}`, `${7*7}` → ¿devuelve 49?), **inyección
de cabeceras / CRLF**, **LDAP/XML/XXE** si hay XML.

## A04 — Diseño inseguro
Lógica de negocio y flujos → su playbook. Falta de límites, flujos abusables, ausencia
de defensa en profundidad. Razona cadenas de ataque.

## A05 — Misconfiguración
Cabeceras de seguridad ausentes (faceta `cabeceras`), mensajes de error con stacktrace,
paneles/consolas expuestos, métodos HTTP de más, directorios por defecto, CORS laxo.

## A06 — Componentes vulnerables y desactualizados
Versiones en banners/JS (nmap `-sV`, httpx, nuclei), librerías JS con CVE conocidos,
frameworks viejos. Correlaciona versión → CVE y da el impacto real.

## A07 — Fallos de identificación y autenticación
Login sin bloqueo (fuerza bruta), sesiones que no expiran, fijación de sesión,
recuperación de contraseña débil, 2FA ausente/evitable, enumeración de usuarios por
mensajes o tiempos distintos.

## A08 — Fallos de integridad de software y datos
Deserialización insegura, actualizaciones/paquetes sin verificar, dependencia de CDNs
sin SRI, webhooks/CI sin firma.

## A09 — Fallos de registro y monitorización
Difícil de probar desde fuera; señala si acciones sensibles no parecen auditadas o si
los errores revelan ausencia de control. Normalmente se razona.

## A10 — SSRF
Ver API7 y el playbook de escalado-impacto. Parámetros con URL → apunta a recursos
internos y al metadata cloud, y ESCALA hasta robar las credenciales del IAM role
(169.254.169.254/latest/meta-data/iam/security-credentials/...). Repórtalo con la
severidad del impacto final (Crítico), no con la de "hace peticiones internas".

## Reporte
Un hallazgo por problema real, con su Axx:2021, PoC replicable y tráfico crudo. No
listes categorías vacías: solo lo que confirmes con evidencia.
