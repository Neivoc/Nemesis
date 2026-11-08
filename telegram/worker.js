// ============================================================
// Cloudflare Worker — webhook de Telegram para el pentest agéntico.
// Responde al INSTANTE y dispara el pentest vía repository_dispatch en GitHub.
//
// Flujo con DOBLE CHECK: cuando mandas un encargo con URL, el bot NO ejecuta;
// muestra qué hará y pide confirmar (✅ Lanzar / ❌ Cancelar). Solo al pulsar ✅
// se dispara. Es stateless: el encargo viaja dentro del mensaje de confirmación
// y al confirmar se vuelve a leer de ahí (no hace falta base de datos).
//
// Variables (Settings -> Variables and Secrets del Worker, como Secret):
//   BOT_TOKEN, CHAT_ID, GH_TOKEN (PAT con Contents:write + Actions:read), REPO,
//   WEBHOOK_SECRET
// ============================================================

const TG = (token, method) => `https://api.telegram.org/bot${token}/${method}`;
const BRIEF_MARK = "📝 Encargo:\n";

const MENU_KB = {
  inline_keyboard: [
    [{ text: "🚀 Nuevo pentest", callback_data: "new" }],
    [
      { text: "📜 Historial", callback_data: "history" },
      { text: "📊 Estado", callback_data: "status" },
    ],
  ],
};
const CONFIRM_KB = {
  inline_keyboard: [[
    { text: "✅ Lanzar", callback_data: "go" },
    { text: "❌ Cancelar", callback_data: "cancel" },
  ]],
};

export default {
  async fetch(request, env, ctx) {
    if (request.method !== "POST") return new Response("ok");
    const secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token");
    if (!env.WEBHOOK_SECRET || secret !== env.WEBHOOK_SECRET) {
      return new Response("forbidden", { status: 403 });
    }
    let update;
    try { update = await request.json(); } catch { return new Response("ok"); }

    const msg = update.message || update.callback_query?.message;
    const chatId = msg?.chat?.id;
    if (!chatId || String(chatId) !== String(env.CHAT_ID)) return new Response("ok");

    const work = handle(update, env).catch((e) => console.log("err", e));
    if (ctx && ctx.waitUntil) ctx.waitUntil(work); else await work;
    return new Response("ok");
  },
};

async function handle(update, env) {
  const send = (text, extra = {}) =>
    api(env, "sendMessage", { chat_id: env.CHAT_ID, text, disable_web_page_preview: true, ...extra });

  // ----- Botones -----
  if (update.callback_query) {
    const cq = update.callback_query;
    await api(env, "answerCallbackQuery", { callback_query_id: cq.id });
    const data = cq.data || "";
    const mid = cq.message?.message_id;

    if (data === "go") {
      const brief = extractBrief(cq.message?.text || "");
      if (!brief) return editMsg(env, mid, "⚠️ No pude leer el encargo. Reenvíalo, por favor.");
      const m = brief.match(/https?:\/\/[^\s]+/i);
      if (!m) return editMsg(env, mid, "⚠️ El encargo no tenía URL.");
      const ok = await dispatch(env, brief, m[0]);
      return editMsg(env, mid, ok
        ? `🚀 Lanzado contra ${m[0]}\nTe mando el informe aquí al terminar.`
        : "❌ No pude disparar el pentest. Revisa GH_TOKEN (Contents:write) y REPO.");
    }
    if (data === "cancel") return editMsg(env, mid, "❌ Cancelado. No se lanzó nada.");
    if (data === "new") return send("✍️ Envíame el objetivo: la URL y qué quieres (p.ej. 'solo la app web, alto impacto').");
    if (data === "history") return sendHistory(env, send);
    if (data === "status") return sendStatus(env, send);
    return sendMenu(env, send);
  }

  // ----- Mensajes -----
  const text = (update.message?.text || "").trim();
  if (!text) return;
  const low = text.toLowerCase();

  if (low === "/start" || low.startsWith("/menu")) return sendMenu(env, send);
  if (low.startsWith("/help")) return sendHelp(send);
  if (low.startsWith("/status")) return sendStatus(env, send);
  if (low.startsWith("/history")) return sendHistory(env, send);

  // Encargo: /scan <texto> o cualquier mensaje con URL -> pide CONFIRMAR (no ejecuta aún).
  let brief = text;
  if (low.startsWith("/scan")) brief = text.replace(/^\/scan@?\S*/i, "").trim();
  const m = brief.match(/https?:\/\/[^\s]+/i);
  if (!m) return send("No veo una URL en tu mensaje. Incluye el http(s)://objetivo, o usa /menu.");

  // Mensaje de confirmación: lleva el encargo dentro (para poder releerlo al pulsar ✅).
  const confirmText =
    "⚠️ Vas a lanzar un pentest. Revisa y confirma.\n\n" +
    `🎯 Target: ${m[0]}\n` +
    BRIEF_MARK + brief + "\n\n" +
    "¿Lanzo el escaneo?";
  return send(confirmText, { reply_markup: CONFIRM_KB });
}

// Extrae el encargo del texto del mensaje de confirmación (lo que va tras el marcador).
function extractBrief(text) {
  const i = text.indexOf(BRIEF_MARK);
  if (i < 0) return null;
  let b = text.slice(i + BRIEF_MARK.length);
  const j = b.indexOf("\n\n¿Lanzo el escaneo?");
  if (j >= 0) b = b.slice(0, j);
  return b.trim();
}

function sendMenu(env, send) {
  setCommands(env);
  return send("🛡️ Pentest agéntico — menú\nElige una opción, o escríbeme el encargo en texto con la URL del objetivo.", {
    reply_markup: MENU_KB,
  });
}

function sendHelp(send) {
  return send(
    "🤖 Cómo usarme:\n\n" +
    "• Lanzar pentest: escríbeme el encargo CON la URL, p.ej.\n" +
    '  "Pentest web a http://1.2.3.4/ — solo la app, sin nmap ni TLS, alto impacto."\n' +
    "  Te pediré CONFIRMAR antes de ejecutar.\n\n" +
    "• /menu — menú con botones\n" +
    "• /history — últimos pentests (con enlace)\n" +
    "• /status — ¿hay algo corriendo? y la última\n\n" +
    "Al terminar cada pentest te mando el informe aquí."
  );
}

// ----- GitHub -----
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

async function listRuns(env, n = 10) {
  const r = await gh(env, `/repos/${env.REPO}/actions/workflows/agentic-pentest.yml/runs?per_page=${n}`);
  if (!r.ok) return null; // null = sin permiso o error (distinto de "no hay runs")
  const j = await r.json();
  return j.workflow_runs || [];
}

const emoji = (x) =>
  x.status !== "completed" ? "⏳" : x.conclusion === "success" ? "✅" : x.conclusion === "failure" ? "❌" : "◽";

function esc(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }

async function sendStatus(env, send) {
  const runs = await listRuns(env, 10);
  if (runs === null) return send("📊 No pude leer el estado. Falta permiso 'Actions: Read' en el GH_TOKEN.");
  if (!runs.length) return send("📊 Aún no hay corridas.");
  const running = runs.filter((x) => x.status !== "completed");
  const last = runs.find((x) => x.status === "completed");
  let t = "📊 Estado\n";
  t += running.length
    ? `⏳ En curso: ${running.length} — ${esc(running[0].display_title)}\n`
    : "✔️ Nada en curso ahora.\n";
  if (last) t += `Última: ${emoji(last)} ${esc(last.display_title)}`;
  return send(t, { parse_mode: "HTML" });
}

async function sendHistory(env, send) {
  const runs = await listRuns(env, 10);
  if (runs === null) return send("📜 No pude leer el historial. Falta permiso 'Actions: Read' en el GH_TOKEN.");
  if (!runs.length) return send("📜 Aún no hay historial.");
  const lines = runs.map((x) => {
    const when = (x.created_at || "").replace("T", " ").replace("Z", "").slice(0, 16);
    return `${emoji(x)} ${when} — <a href="${x.html_url}">${esc(x.display_title)}</a>`;
  });
  return send("📜 Últimos pentests:\n" + lines.join("\n"), { parse_mode: "HTML" });
}

// ----- Telegram helpers -----
function api(env, method, body) {
  return fetch(TG(env.BOT_TOKEN, method), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}
function editMsg(env, message_id, text) {
  return api(env, "editMessageText", { chat_id: env.CHAT_ID, message_id, text, disable_web_page_preview: true });
}
function setCommands(env) {
  return api(env, "setMyCommands", {
    commands: [
      { command: "menu", description: "Menú principal" },
      { command: "scan", description: "Lanzar pentest (incluye la URL)" },
      { command: "history", description: "Historial de pentests" },
      { command: "status", description: "¿Hay algo corriendo?" },
      { command: "help", description: "Ayuda" },
    ],
  });
}
