# Skill · XSS (datos: dalfox)

Facet: análisis de la salida de dalfox (y params descubiertos por arjun).
Mapea a OWASP Top 10 2021: A03 (Injection) — Cross-Site Scripting.

Revisa SOLO sobre los datos:
- Hallazgos confirmados por dalfox (`[POC]`, `[G]`, `[V]`): parámetro, URL, tipo
  (reflejado / DOM), y el vector que disparó.
- Reflejos potenciales (`[R]`) que merezcan verificación.
- Parámetros de entrada relevantes (de arjun) que amplíen la superficie.

Para cada hallazgo: severidad, parámetro/URL afectada, tipo de XSS e impacto
(robo de sesión, ejecución en el navegador de la víctima, etc.). No reproduzcas
payloads completos; resume el vector. No inventes hallazgos que no estén en los datos.

Nota: dalfox detecta sobre todo XSS reflejado/DOM. El **stored XSS** y los casos muy
dependientes de contexto suelen necesitar verificación manual: márcalos como pendientes.
