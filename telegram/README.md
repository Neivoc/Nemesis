# Bot de Telegram — respuesta instantánea (Cloudflare Worker)

Dos modos para el bot, **elige uno** (no ambos a la vez):

- **Poller** (`.github/workflows/telegram-bot.yml`): por cron cada ~5 min. Cero setup
  extra, pero NO instantáneo. Usa `getUpdates`.
- **Webhook** (este Worker): **instantáneo**. Telegram avisa al Worker en cuanto escribes.
  Requiere desplegar el Worker una vez.

⚠️ **No se pueden usar los dos a la vez**: al poner un webhook, `getUpdates` deja de
funcionar (el poller dará 409 y no hará nada). Si vuelves al poller, borra el webhook
(`deleteWebhook`, ver abajo).

## Desplegar el Worker (una vez, ~5 min)

1. Entra en https://dash.cloudflare.com → **Workers & Pages** → **Create** → **Create Worker**.
   Dale un nombre (p.ej. `nemesis-bot`) y **Deploy**. Luego **Edit code**.
2. Pega el contenido de `worker.js` (este directorio), reemplazando lo que haya. **Deploy**.
3. En el Worker → **Settings** → **Variables and Secrets**, añade estas (tipo **Secret**):

   | Nombre | Valor |
   |---|---|
   | `BOT_TOKEN` | token del bot (@BotFather) |
   | `CHAT_ID` | tu chat id |
   | `GH_TOKEN` | PAT con **Contents: Read and write** en `Neivoc/Nemesis` (sirve el mismo REPO_PAT) |
   | `REPO` | `Neivoc/Nemesis` |
   | `WEBHOOK_SECRET` | una cadena aleatoria larga que inventes (p.ej. 32+ caracteres) |

   Guarda y vuelve a **Deploy** si te lo pide. Copia la **URL** del Worker, del estilo
   `https://nemesis-bot.TU-SUBDOMINIO.workers.dev`.

4. **Registra el webhook en Telegram** (una sola vez). En tu navegador, pon tu token,
   tu URL del Worker y el MISMO `WEBHOOK_SECRET`:

   ```
   https://api.telegram.org/bot<BOT_TOKEN>/setWebhook?url=https://nemesis-bot.TU-SUBDOMINIO.workers.dev&secret_token=<WEBHOOK_SECRET>
   ```

   Debe responder `{"ok":true,"result":true,"description":"Webhook was set"}`.

5. Escríbele al bot. Debería responder **al instante**.

## Volver al poller (si quieres)

Borra el webhook y el poller por cron vuelve a funcionar:

```
https://api.telegram.org/bot<BOT_TOKEN>/deleteWebhook
```

## Cómo dispara el pentest

El Worker NO commitea `scope.txt`. Envía un `repository_dispatch` (tipo `telegram-scan`)
con tu encargo en `client_payload.brief`. El workflow `agentic-pentest` lo materializa en
`scope.txt` al vuelo, valida el alcance con `scope.sh` y corre. El informe vuelve a
Telegram desde el propio workflow.

## Seguridad

- El Worker solo acepta peticiones con la cabecera secreta `X-Telegram-Bot-Api-Secret-Token`
  igual a `WEBHOOK_SECRET` (así nadie puede llamar a tu Worker directamente).
- Y solo actúa sobre mensajes de tu `CHAT_ID` (allowlist). Cualquier otro chat se ignora.
- El alcance real lo sigue validando `scope.sh` en el workflow: aunque el brief pida otro
  host, si no está permitido, el workflow lo rechaza.
