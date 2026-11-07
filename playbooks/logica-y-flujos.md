# Playbook · Lógica de negocio y flujos (IDOR, abuso de flujo, autorización)

Objetivo: estos bugs NO los encuentra un escáner; hay que entender QUÉ hace la app y
abusar de sus reglas. OWASP 2021: A01 (Broken Access Control), A04 (Insecure Design).

## Paso 0 — Reconstruir el flujo (clave en SPAs)
Si la web es una SPA (Angular/React), `curl` a la home da HTML casi vacío. Haz esto:
1. Baja los bundles JS (ya vienen de `js-mine.sh`) y extrae los endpoints de la API
   (`/rest/...`, `/api/...`), métodos y parámetros.
2. Reconstruye los flujos a partir de esa API: registro, login, carrito, checkout,
   cupones, saldo, roles/perfiles, subida de archivos.
3. Identifica dónde hay ESTADO y DINERO/PRIVILEGIO: ahí viven los bugs de lógica.

## Qué probar (con sesión; usa `run-tool.sh http`)
- **IDOR**: cambia identificadores (`id`, `userId`, `basketId`, `orderId`) por otros
  valores y mira si accedes a datos ajenos. Compara con y sin sesión / con dos usuarios.
- **Autorización vertical**: llama endpoints de admin (`/rest/admin/...`) con sesión de
  usuario normal. ¿Responde 200 en vez de 401/403?
- **Saltarse pasos del flujo**: ve directo al paso final (confirmar pedido, aplicar
  descuento) sin los pasos previos. ¿Lo acepta?
- **Manipulación de parámetros de negocio**: precio, cantidad (0 o negativa), moneda,
  descuento, puntos; reenvía el request alterado y mira si lo respeta el servidor.
- **Reuso/replay**: ¿un cupón/token de un solo uso se puede aplicar dos veces? (ver también
  el playbook de race conditions para el caso concurrente).
- **Registro/roles**: ¿puedes auto-asignarte un rol (`role: admin`) en el registro?

## Regla de oro
El servidor es la autoridad. Todo lo que el cliente "decide" (precio, rol, cantidad,
paso del flujo) tiene que RE-validarlo el servidor. Donde no lo haga, hay hallazgo.

## Reporte
Describe el flujo esperado, el request que lo rompe y el impacto de negocio concreto
(p. ej. "comprar con precio 0", "ver pedidos de otro usuario", "escalar a admin").
