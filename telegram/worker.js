// ============================================================
// Cloudflare Worker — webhook de Telegram para el pentest agéntico.
// Responde al INSTANTE (a diferencia del poller por cron) y dispara el pentest
// vía repository_dispatch en GitHub (no necesita commitear scope.txt).
//
// Variables de entorno (Settings -> Variables and Secrets del Worker, como Secret):
//   BOT_TOKEN        token del bot (@BotFather)
//   CHAT_ID          tu chat id (allowlist: solo este chat manda)
//   GH_TOKEN         PAT con permiso 'contents: write' en el repo (dispara el workflow)
//   REPO             "Neivoc/Nemesis"
//   WEBHOOK_SECRET   cadena aleatoria; Telegram la reenvía y la verificamos
//
// Seguridad: 1) cabecera secreta del webhook, 2) allowlist por chat_id.
// ============================================================

const TG = (token, method) => `https://api.telegram.org/bot${token}/${method}`;

const MENU_KB = {
  inline_keyboard: [
    [{ text: "🚀 Nuevo pentest", callback_data: "new" }],
    [
      { text: "📜 Historial", callback_data: "history" },
      { text: "📊 Estado", callback_data: "status" },
    ],
  ],
};

export default {
  async fetch(request, env, ctx) {
    // Solo POST con la cabecera secreta correcta.
    if (request.method !== "POST") return new Response("ok");
    const secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token");
    if (!env.WEBHOOK_SECRET || secret !== env.WEBHOOK_SECRET) {
      return new Response("forbidden", { status: 403 });
    }

    let update;
    try { update = await request.json(); } catch { return new Response("ok"); }

    const msg = update.message || update.callback_query?.message;
    const chatId = msg?.chat?.id;
    // Allowlist: ignora cualquier chat que no sea el tuyo.
    if (!chatId || String(chatId) !== String(env.CHAT_ID)) return new Response("ok");

    // Procesa en segundo plano y responde 200 enseguida a Telegram.
    const work = handle(update, env).catch((e) => console.log("err", e));
    if (ctx && ctx.waitUntil) ctx.waitUntil(work); else await work;
    return new Response("ok");
  },
};

async function handle(update, env) {
  const send = (text, extra = {}) =>
    api(env, "sendMessage", { chat_id: env.CHAT_ID, text, disable_web_page_preview: true, ...extra });

  // Botones
  if (update.callback_query) {
    const cq = update.callback_query;
    await api(env, "answerCallbackQuery", { callback_query_id: cq.id });
    const data = cq.data || "";
    if (data === "new") return send("✍️ Envíame el objetivo: la URL y qué quieres (p.ej. 'solo la app web, alto impacto').");
    if (data === "history") return sendHistory(env, send);
    if (data === "status") return sendStatus(env, send);
    return sendMenu(env, send);
  }

  const text = (update.message?.text || "").trim();
  if (!text) return;
  const low = text.toLowerCase();

  if (low === "/start" || low.startsWith("/menu")) return sendMenu(env, send);
  if (low.startsWith("/help")) return sendHelp(send);
  if (low.startsWith("/status")) return sendStatus(env, send);
  if (low.startsWith("/history")) return sendHistory(env, send);

  // Encargo de pentest: /scan <texto> o cualquier mensaje con URL.
  let brief = text;
  if (low.startsWith("/scan")) brief = text.replace(/^\/scan@?\S*/i, "").trim();
  const m = brief.match(/https?:\/\/[^\s]+/i);
  if (!m) return send("No veo una URL en tu mensaje. Incluye el http(s)://objetivo, o usa /menu.");

  const target = m[0];
  const ok = await dispatch(env, brief, target);
  return ok
    ? send(`🚀 Lanzando pentest contra ${target}\nTe mando el informe aquí al terminar (unos minutos).`)
    : send("❌ No pude disparar el pentest. Revisa GH_TOKEN (permiso contents:write) y REPO.");
}

function sendMenu(env, send) {
  return send("🛡️ Pentest agéntico — menú\nElige una opción, o escríbeme el encargo en texto con la URL del objetivo.", {
    reply_markup: MENU_KB,
  });
}

function sendHelp(send) {
  return send(
    "🤖 Cómo usarme:\n\n" +
    "• Lanzar pentest: escríbeme el encargo CON la URL, p.ej.\n" +
    '  "Pentest web a http://1.2.3.4/ — solo la app, sin nmap ni TLS, alto impacto."\n' +
    "  (o /scan <encargo>)\n\n" +
    "• /menu — menú con botones\n" +
    "• /history — últimos pentests\n" +
    "• /status — estado de las corridas\n\n" +
    "Al terminar cada pentest te mando el informe aquí."
  );
}

// --- GitHub ---
function gh(env, path, init = {}) {
  return fetch(`https://api.github.com${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${env.GH_TOKEN}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "nemesis-telegram-worker",
      ...(init.headers || {}),
    },
  });
}

async function dispatch(env, brief, target) {
  const r = await gh(env, `/repos/${env.REPO}/dispatches`, {
    method: "POST",
    body: JSON.stringify({ event_type: "telegram-scan", client_payload: { brief, target } }),
  });
  return r.status === 204;
}

async function listRuns(env, n = 5) {
  const r = await gh(env, `/repos/${env.REPO}/actions/workflows/agentic-pentest.yml/runs?per_page=${n}`);
  if (!r.ok) return [];
  const j = await r.json();
  return j.workflow_runs || [];
}

async function sendStatus(env, send) {
  const runs = await listRuns(env, 5);
  if (!runs.length) return send("📊 (sin datos de corridas)");
  const lines = runs.map((x) => `• ${x.status}/${x.conclusion || "-"} — ${x.display_title || x.name}`);
  return send("📊 Últimas corridas:\n" + lines.join("\n"));
}

async function sendHistory(env, send) {
  const runs = await listRuns(env, 10);
  if (!runs.length) return send("📜 (aún no hay historial)");
  const lines = runs.map((x) => {
    const when = (x.created_at || "").replace("T", " ").replace("Z", "");
    return `• ${when} — ${x.display_title || x.name}`;
  });
  return send("📜 Últimos pentests:\n" + lines.join("\n"));
}

async function api(env, method, body) {
  return fetch(TG(env.BOT_TOKEN, method), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}
