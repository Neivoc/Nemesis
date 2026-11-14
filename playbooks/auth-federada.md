# Playbook · OAuth 2.0 / OIDC / SAML / SSO

Si la app usa "login con Google/Microsoft/GitHub", SSO corporativo o SAML, hay una familia de
ataques propia que NO cubre el análisis genérico de JWT/sesión. Mapea a A01/A07:2021, API2:2023.

## OAuth 2.0 / OIDC
- **redirect_uri laxo**: cambia `redirect_uri` a un dominio/ruta que controles o a un open
  redirect de la propia app → el `code`/token se te filtra. Prueba subdominios, path traversal
  en la ruta de callback, `//`, `@`, sufijos (`victima.com.tuyo.com`).
- **state ausente/no validado**: si falta `state` o no se verifica → CSRF de login (forzar que
  la víctima inicie sesión en tu cuenta, o enlazar su cuenta a la tuya).
- **Fuga del `code`**: en el `Referer`, en logs, o reutilizable (el code debe ser de un solo uso).
- **Flujo implícito / `response_type=token`**: token en la URL (fragment) → fuga por historial/Referer.
- **PKCE downgrade**: si el cliente usa PKCE, intenta forzar su ausencia o `plain`.
- **`id_token` mal validado**: firma (`alg:none`, confusión), `aud`/`iss`/`nonce`/expiración no
  verificados → forja identidad (se solapa con el playbook JWT de avanzados.md).
- **Account takeover por email no verificado**: registrarte con el email de la víctima vía un
  IdP que no verifica email, y que la app haga merge de cuentas por email.
- **Scope/consent**: pedir scopes de más; "consent phishing".

## SAML
- **Signature wrapping (XSW)**: envuelve/duplica elementos para que la firma valide un nodo y la
  app lea otro → suplantas al usuario/rol.
- **Firma ausente o no verificada**, comentarios en `NameID` (`admin<!---->@x`), XXE en el XML
  del SAMLResponse, `Recipient`/`Audience`/`NotOnOrAfter` no validados, replay de aserciones.

## Cómo probar
Captura el flujo con `http` (y el navegador para el redirect real), identifica el IdP y cada
parámetro, y manipula uno a uno. Mantente en scope: el `redirect_uri` de prueba y cualquier
exfiltración apuntan a un recurso EN SCOPE. Escala a **toma de cuenta** como impacto final.
