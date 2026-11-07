# Skill · Cabeceras de seguridad (datos: curl -I)

Facet: análisis de cabeceras HTTP de respuesta.
Mapea a OWASP Top 10 2021: A05 (Security Misconfiguration).

Revisa SOLO sobre los datos. Para cada cabecera, di si está presente, ausente o mal configurada:
- `Strict-Transport-Security` (HSTS): presente, max-age suficiente (>= 15552000), includeSubDomains.
- `Content-Security-Policy`: presente y no permisiva en exceso (sin `unsafe-inline`/`*` innecesarios).
- `X-Frame-Options` o CSP `frame-ancestors` (clickjacking).
- `X-Content-Type-Options: nosniff`.
- `Referrer-Policy`.
- `Permissions-Policy`.
- Cookies: flags `Secure`, `HttpOnly`, `SameSite`.
- Cabeceras que FILTRAN información y deberían ocultarse: `Server`, `X-Powered-By`, `X-AspNet-Version`.

Para cada hallazgo: severidad, cabecera afectada, valor observado vs. recomendado,
e impacto. No asumas cabeceras que no estén en los datos.
