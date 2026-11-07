# Skill · Hallazgos nuclei → OWASP Top 10 (datos: nuclei.jsonl)

Facet: triage de los hallazgos de nuclei (una línea JSON por hallazgo).
Cada objeto trae típicamente: `template-id`, `info.name`, `info.severity`,
`info.tags`, `matched-at`, `type`.

Para CADA hallazgo de los datos:
- Resúmelo (qué detectó y en qué URL/endpoint — `matched-at`).
- Asigna la severidad que trae nuclei (`info.severity`) y evalúa la explotabilidad real.
- Mapea a la categoría OWASP Top 10 2021 más adecuada:
  - A01 Broken Access Control
  - A02 Cryptographic Failures
  - A03 Injection
  - A04 Insecure Design
  - A05 Security Misconfiguration
  - A06 Vulnerable & Outdated Components
  - A07 Identification & Authentication Failures
  - A08 Software & Data Integrity Failures
  - A09 Security Logging & Monitoring Failures
  - A10 Server-Side Request Forgery (SSRF)
- Marca los probables falsos positivos y por qué.

No inventes hallazgos que no estén en el JSONL. Si el fichero está vacío, dilo claramente.
