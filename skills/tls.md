# Skill · TLS / cifrado (datos: testssl.sh)

Facet: análisis de la configuración TLS/SSL.
Mapea a OWASP Top 10 2021: A02 (Cryptographic Failures).

Revisa SOLO sobre los datos:
- Protocolos obsoletos habilitados: SSLv2, SSLv3, TLS 1.0, TLS 1.1 (deberían estar deshabilitados).
- Soporte de TLS 1.2 / 1.3 (deseable).
- Suites de cifrado débiles: RC4, 3DES/DES, export, NULL, anónimas (ADH/AECDH), MD5.
- Ausencia de forward secrecy (suites no ECDHE/DHE).
- Nota de calidad general (letra/grade) si nmap la reporta.
- Problemas de certificado si aparecen: caducado, autofirmado, CN/SAN que no coincide, firma débil (SHA1).

Para cada hallazgo: severidad, protocolo/suite afectada, e impacto (p. ej. degradación,
descifrado, MITM). No inventes suites o protocolos que no estén en los datos.
