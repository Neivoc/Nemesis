# Skill · Superficie API → OWASP API Security Top 10 2023 (datos: arjun/params)

Facet: triage de los parámetros y endpoints de API descubiertos (salida de arjun en
out/params.txt, más lo que asomen los bundles JS). Es análisis de SUPERFICIE: señala
RIESGO probable y qué habría que probar activamente; no confirma explotación (eso lo
hace el agente). Mapea a OWASP API Security Top 10 2023.

## Qué buscar en los datos
- **Parámetros/paths con identificadores de objeto** (`id`, `userId`, `orderId`,
  `basketId`, UUIDs) → posible **API1 BOLA**: señálalos como candidatos a probar
  cambiando el ID entre usuarios.
- **Endpoints de administración o acciones privilegiadas** (`/admin`, `delete`,
  `role`, `grant`) → posible **API5 BFLA**.
- **Parámetros que aceptan URL/recurso** (`url`, `callback`, `webhook`, `image`,
  `redirect`, `next`) → posible **API7 SSRF** / open redirect.
- **Campos de escritura de propiedades sensibles** (`role`, `isAdmin`, `verified`,
  `price`, `balance`) → posible **API3 mass assignment**.
- **Rutas versionadas o de entorno** (`/v1`, `/v2`, `/dev`, `/staging`, `/debug`,
  `/swagger`, `/openapi`, `/graphql`) → **API9 inventario impropio**.
- **Paginación/límites ausentes** (`limit`, `page`, `size` sin tope evidente) →
  **API4 consumo sin límite**.

## Cómo reportar
Para cada riesgo: la categoría APIx:2023, el endpoint/parámetro concreto, por qué es
sospechoso y la prueba activa que lo confirmaría. No afirmes la vuln sin evidencia:
di "candidato a BOLA, requiere validación activa cambiando el ID entre dos sesiones".
Prioriza API1 (BOLA) y API5 (BFLA): son los de mayor impacto y más comunes.
