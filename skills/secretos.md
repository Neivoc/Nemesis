# Skill · Secretos y exposición en bundles JS (datos: js-mine.sh)

Facet: análisis de lo extraído de los bundles JavaScript del front.
Mapea a OWASP Top 10 2021: A05 (Security Misconfiguration) y A02 (Cryptographic
Failures); credenciales hardcodeadas = CWE-798.

Los datos traen: URLs de los JS, hallazgos de trufflehog, endpoints/rutas y posibles
claves por regex. Revisa SOLO sobre esos datos:

- **Secretos de trufflehog**: prioriza los `verificado=true` (clave VIVA = crítico).
  Clasifica por tipo (AWS, Google, Stripe, token genérico...).
- **Claves/tokens por regex**: distingue lo peligroso de lo benigno:
  - ⚠️ Peligroso: secretos de servidor, claves privadas, tokens de admin/servicio.
  - ✅ Normalmente benigno: claves PÚBLICAS de frontend por diseño (p. ej.
    `publishable key` de Stripe, API keys de Maps restringidas por dominio).
  No marques como crítico algo que es público por diseño; explícalo.
- **Endpoints / rutas internas**: APIs no documentadas, rutas de admin/debug,
  flags de entorno (`/internal`, `/debug`, `staging`), que amplían la superficie.

Para cada hallazgo: severidad (según si el secreto está vivo y qué protege),
qué expone e impacto. No inventes nada que no esté en los datos. Si no hay
secretos ni endpoints sensibles, dilo.
