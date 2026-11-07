# Skill · JWT (datos: jwt_tool)

Facet: análisis de la salida de jwt_tool sobre un token de sesión de prueba.
Mapea a OWASP Top 10 2021: A02 (Cryptographic Failures) y A07 (Identification &
Authentication Failures).

Revisa SOLO sobre los datos:
- Algoritmo: `alg: none` aceptado, o confusión RS256→HS256 (clave pública como secreto).
- Firma: secreto débil/crackeable (si jwt_tool reporta un hallazgo de fuerza bruta).
- Claims: expiración (`exp`) ausente o muy larga; `iat`/`nbf` mal usados.
- Claims sensibles o manipulables (`role`, `admin`, `user_id`) sin protección.
- Divulgación de información en el payload (datos personales, internos).

Para cada hallazgo: severidad, qué permite (p. ej. forjar un token de admin, saltarse
la autenticación) e impacto. No inventes resultados que no estén en la salida de jwt_tool.
Si solo hay decodificación informativa y ningún fallo, dilo claramente.
