# Playbook · WebSocket y Server-Sent Events (canales en tiempo real)

Chats, notificaciones, dashboards en vivo y muchos chatbots usan WebSocket (`ws://`/`wss://`) o
SSE. Son superficie que el crawling HTTP normal no ve. Sácalos del JS del front (URL del socket,
protocolo, primeros mensajes) y pruébalos. Mapea a A01/A03/A07 según el fallo.

## WebSocket
- **CSWSH (Cross-Site WebSocket Hijacking)**: ¿el handshake se autoriza SOLO por la cookie y NO
  valida `Origin`? Entonces una página atacante abre el socket con la sesión de la víctima y lee/
  envía mensajes → robo de datos o acciones. Comprueba si `Origin` arbitrario es aceptado.
- **Autorización por mensaje**: tras conectar, ¿puedes pedir/alterar datos de otros usuarios
  enviando sus IDs en los mensajes (IDOR sobre el canal)? ¿Hay acciones privilegiadas que la UI
  no ofrece pero el protocolo acepta?
- **Inyección sobre el canal**: los mensajes suelen llegar a un sink (DOM → XSS, consulta → SQL/
  NoSQL, comando). Prueba los mismos payloads de inyección/XSS pero por el WebSocket.
- **Falta de cifrado** (`ws://` en vez de `wss://`), falta de rate-limit, mensajes sin validar.

## Server-Sent Events (SSE) / long-polling
- Autorización del stream (¿un usuario recibe eventos de otro?), fuga de datos en los eventos,
  inyección si el contenido del evento se renderiza en el DOM.

## Cómo probar
Reproduce el handshake y los mensajes con el navegador (Playwright) o con un cliente WS por `http`
si el entorno lo permite; observa qué acepta sin autorizar. Mantente en scope y demuestra el
impacto real (datos ajenos leídos, acción ejecutada), sin floodear el canal.
