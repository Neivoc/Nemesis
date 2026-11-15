// ============================================================
// Cloudflare Worker — webhook de Telegram para el pentest agéntico.
// Responde al INSTANTE y dispara el pentest vía repository_dispatch en GitHub.
//
// Flujo con DOBLE CHECK: cuando mandas un encargo con URL, el bot NO ejecuta;
// muestra qué hará y pide confirmar (✅ Lanzar / ❌ Cancelar). Solo al pulsar ✅
// se dispara. Es STATELESS (sin base de datos): el encargo viaja dentro del
// mensaje de confirmación y se vuelve a leer de ahí. Para "info adicional" el
// usuario RESPONDE al mensaje de confirmación y Telegram nos devuelve ese texto
// en reply_to_message, así que tampoco hace falta estado.
//
// Variables (Settings -> Variables and Secrets del Worker, como Secret):
//   BOT_TOKEN, CHAT_ID, GH_TOKEN (PAT con Contents:write + Actions:read), REPO,
//   WEBHOOK_SECRET
// ============================================================

const TG = (token, method) => `https://api.telegram.org/bot${token}/${method}`;
const BRIEF_MARK = "📝 Encargo:\n";
const BRIEF_END = "\n\n💬";              // fin del bloque de encargo en la tarjeta de confirmación
const FIND_MARK = "🎯 Hallazgo:\n";       // hallazgo dentro de la tarjeta de escalado
// Sentinelas para saber a qué pregunta responde un force_reply (sin estado).
const ADD_SENTINEL = "🆕 Autorizar objetivo";
const URL_SENTINEL = "✍️ Pega la URL";

// Perfiles = una directiva de texto que se añade al encargo; el intake la lee y
// fija la política (web_only, etc.). Es "piso no techo": orienta, no limita de más.
const PROFILES = {
  rapido:   "Perfil: RÁPIDO — prioriza hallazgos de alto impacto y rápidos; no hace falta ser exhaustivo.",
  profundo: "Perfil: PROFUNDO — primera pasada a fondo, sin límite de técnica; agota la superficie.",
  web:      "Perfil: SOLO WEB — céntrate en la app web; omite nmap, infraestructura y TLS.",
  chatbot:  "Perfil: CHATBOT/SPA — es una app con chatbot/IA o SPA; céntrate en la app y su lógica (prompt injection, excessive agency, etc.).",
  vdp:      "Perfil: VDP PRODUCCIÓN-SEGURO — NO DoS ni stress, NO métodos destructivos (sin PUT/DELETE/PATCH que cambien estado), ritmo contenido y solo PoC mínima necesaria.",
};
const PROFILE_KB = { inline_keyboard: [
  [{ text: "⚡ Rápido", callback_data: "pf:rapido" }, { text: "🔬 Profundo", callback_data: "pf:profundo" }],
  [{ text: "🌐 Solo web", callback_data: "pf:web" }, { text: "🤖 Chatbot", callback_data: "pf:chatbot" }],
  [{ text: "🛡️ VDP-seguro", callback_data: "pf:vdp" }],
  [{ text: "« Volver", callback_data: "pfback" }],
] };

const MENU_KB = {
  inline_keyboard: [
    [{ text: "🎯 Nuevo escaneo", callback_data: "new" }],
    [{ text: "📋 Objetivos", callback_data: "targets" }, { text: "📊 Estado", callback_data: "status" }],
    [{ text: "🗂️ Historial", callback_data: "history" }, { text: "❓ Ayuda / Alcance", callback_data: "help" }],
  ],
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

  if (update.callback_query) return handleCallback(update.callback_query, env, send);
  return handleMessage(update.message || {}, env, send);
}

// ============================================================
// BOTONES
// ============================================================
async function handleCallback(cq, env, send) {
  await api(env, "answerCallbackQuery", { callback_query_id: cq.id });
  const data = cq.data || "";
  const mid = cq.message?.message_id;
  const ctext = cq.message?.text || "";

  // ---- Lanzar / cancelar ----
  if (data === "go") {
    const brief = extractBrief(ctext);
    if (!brief) return editMsg(env, mid, "⚠️ No pude leer el encargo. Reenvíalo, por favor.");
    const m = brief.match(/https?:\/\/[^\s]+/i);
    if (!m) return editMsg(env, mid, "⚠️ El encargo no tenía URL.");
    const ok = await dispatch(env, brief, m[0]);
    return editMsg(env, mid, ok
      ? `🚀 Lanzado contra ${m[0]}\nTe mando el informe aquí al terminar.`
      : "❌ No pude disparar el pentest. Revisa GH_TOKEN (Contents:write) y REPO.");
  }
  if (data === "cancel") return editMsg(env, mid, "❌ Cancelado. No se lanzó nada.");

  // ---- Perfiles (sobre la tarjeta de confirmación) ----
  if (data === "prof") return editKb(env, mid, PROFILE_KB);
  if (data === "pfback") return editKb(env, mid, confirmKb());
  if (data.startsWith("pf:")) {
    const key = data.slice(3);
    if (!PROFILES[key]) return editKb(env, mid, confirmKb());
    const brief = applyProfile(extractBrief(ctext) || "", key);
    const card = confirmCard(brief);
    return editMsg(env, mid, card.text, { reply_markup: card.reply_markup });
  }

  // ---- Nuevo escaneo: selector de objetivo ----
  if (data === "new") return sendTargetPicker(env, send);
  if (data === "freeurl") {
    return send(URL_SENTINEL + " del objetivo (puedes añadir notas en el mismo mensaje):",
      { reply_markup: { force_reply: true, input_field_placeholder: "http://… + notas" } });
  }
  if (data.startsWith("t:")) {
    const url = entryToUrl(data.slice(2));
    const card = confirmCard(`target: ${url}`);
    return editMsg(env, mid, card.text, { reply_markup: card.reply_markup });
  }

  // ---- Objetivos (allowlist) ----
  if (data === "targets") return sendTargets(env, send);
  if (data === "addt") {
    return send(ADD_SENTINEL + " — respóndeme con el dominio o IP a añadir (p.ej. ejemplo.edu):",
      { reply_markup: { force_reply: true, input_field_placeholder: "ejemplo.edu" } });
  }
  if (data === "delt") return sendTargetsToRemove(env, send);
  if (data.startsWith("rm:")) {
    const e = data.slice(3);
    return editMsg(env, mid, `🗑️ ¿Quitar «${e}» de la allowlist? Dejará de poder escanearse.`,
      { reply_markup: { inline_keyboard: [[
        { text: "✅ Quitar", callback_data: `rd:${e}` }, { text: "❌ Cancelar", callback_data: "cancel" }]] } });
  }
  if (data.startsWith("rd:")) {
    const e = data.slice(3);
    const r = await allowlistRemove(env, e);
    return editMsg(env, mid, r === "ok" ? `🗑️ Quitado «${e}» de la allowlist.`
      : r === "miss" ? `ℹ️ «${e}» ya no estaba en la allowlist.`
      : "❌ No pude editar allowlist.txt. Revisa GH_TOKEN (Contents:write) y REPO.");
  }
  if (data.startsWith("aa:")) {
    const dom = data.slice(3);
    const r = await allowlistAdd(env, dom);
    return editMsg(env, mid, r === "ok" ? `✅ Autorizado: «${dom}» añadido a la allowlist.`
      : r === "dup" ? `ℹ️ «${dom}» ya estaba autorizado.`
      : "❌ No pude editar allowlist.txt. Revisa GH_TOKEN (Contents:write) y REPO.");
  }

  // ---- Fase 2: acciones por hallazgo (v:<id> verificar, e:<id> escalar) ----
  if (data.startsWith("v:") || data.startsWith("e:")) {
    const id = data.slice(2);
    const f = parseFinding(ctext, id);
    if (!f) return editMsg(env, mid, `⚠️ No pude releer el hallazgo #${id}. Relanza el pentest o usa /status.`);
    if (data.startsWith("e:")) {
      return editMsg(env, mid,
        `⚠️ Escalar #${id}: pruebas más intensas sobre un hallazgo YA detectado ` +
        `(sin DoS/stress ni destrucción de datos, solo lo necesario para demostrar impacto).\n\n` +
        FIND_MARK + f.line + "\n\n¿Confirmas el escalado?",
        { reply_markup: { inline_keyboard: [[
          { text: "✅ Confirmar escalado", callback_data: `eg:${id}` },
          { text: "❌ Cancelar", callback_data: "cancel" }]] } });
    }
    const ok = await dispatch(env, followupBrief("verificar", id, f), f.url);
    return editMsg(env, mid, ok
      ? `🔍 Verificando #${id}: ${f.titulo}\nTe mando el resultado aquí al terminar.`
      : "❌ No pude lanzar la verificación. Revisa GH_TOKEN (Contents:write) y REPO.");
  }
  if (data.startsWith("eg:")) {
    const id = data.slice(3);
    const f = parseFinding(ctext, id, FIND_MARK);
    if (!f) return editMsg(env, mid, `⚠️ No pude releer el hallazgo #${id} para escalar.`);
    const ok = await dispatch(env, followupBrief("escalar", id, f), f.url);
    return editMsg(env, mid, ok
      ? `⬆️ Escalando #${id}: ${f.titulo}\nTe mando el resultado aquí al terminar.`
      : "❌ No pude lanzar el escalado. Revisa GH_TOKEN (Contents:write) y REPO.");
  }

  if (data === "history") return sendHistory(env, send);
  if (data === "status") return sendStatus(env, send);
  if (data === "help") return sendHelp(env, send);
  if (data === "menu") return sendMenu(env, send);
  return sendMenu(env, send);
}

// ============================================================
// MENSAJES
// ============================================================
async function handleMessage(message, env, send) {
  const text = (message.text || "").trim();
  if (!text) return;

  // ---- Respuestas (force_reply o reply a la tarjeta de confirmación) ----
  const rt = message.reply_to_message?.text || "";
  if (rt) {
    // (a) Info adicional: respondió a la tarjeta de confirmación -> añadir contexto al encargo.
    if (rt.includes(BRIEF_MARK)) {
      const brief = extractBrief(rt);
      if (!brief) return send("⚠️ No pude leer el encargo original. Reenvíalo, por favor.");
      const card = confirmCard(brief + "\nContexto adicional: " + text);
      await editMsg(env, message.reply_to_message.message_id, card.text, { reply_markup: card.reply_markup });
      return send("✅ Contexto añadido al encargo. Revisa la tarjeta y pulsa ✅ Lanzar.");
    }
    // (b) Añadir objetivo a la allowlist.
    if (rt.includes(ADD_SENTINEL)) {
      const host = sanitizeHost(text);
      if (!host) return send("⚠️ Eso no parece un dominio o IP válido. Ejemplo: ejemplo.edu o 10.0.0.5");
      return send(`➕ ¿AUTORIZAR escaneos contra «${host}»? Se añadirá a la allowlist del repo.`,
        { reply_markup: { inline_keyboard: [[
          { text: "✅ Autorizar", callback_data: `aa:${host}` }, { text: "❌ Cancelar", callback_data: "cancel" }]] } });
    }
    // (c) URL libre.
    if (rt.includes(URL_SENTINEL)) {
      if (!/https?:\/\/[^\s]+/i.test(text)) return send("No veo una URL. Incluye el http(s)://objetivo.");
      const card = confirmCard(text);
      return send(card.text, { reply_markup: card.reply_markup });
    }
  }

  const low = text.toLowerCase();
  if (low === "/start" || low.startsWith("/menu")) return sendMenu(env, send);
  if (low.startsWith("/nuevo")) return sendTargetPicker(env, send);
  if (low.startsWith("/objetivos")) return sendTargets(env, send);
  if (low.startsWith("/help") || low.startsWith("/alcance")) return sendHelp(env, send);
  if (low.startsWith("/status")) return sendStatus(env, send);
  if (low.startsWith("/history")) return sendHistory(env, send);

  // Encargo libre: /scan <texto> o cualquier mensaje con URL -> pide CONFIRMAR.
  let brief = text;
  if (low.startsWith("/scan")) brief = text.replace(/^\/scan@?\S*/i, "").trim();
  if (!/https?:\/\/[^\s]+/i.test(brief)) {
    return send("No veo una URL en tu mensaje. Incluye el http(s)://objetivo, elige uno en 🎯 Nuevo escaneo, o usa /menu.");
  }
  const card = confirmCard(brief);
  return send(card.text, { reply_markup: card.reply_markup });
}

// ============================================================
// TARJETA DE CONFIRMACIÓN (stateless: el encargo viaja dentro)
// ============================================================
function confirmKb() {
  return { inline_keyboard: [
    [{ text: "✅ Lanzar", callback_data: "go" }, { text: "❌ Cancelar", callback_data: "cancel" }],
    [{ text: "⚙️ Perfil", callback_data: "prof" }],
  ] };
}
function confirmCard(brief) {
  const m = brief.match(/https?:\/\/[^\s]+/i);
  const target = m ? m[0] : "(sin URL)";
  return {
    text:
      "⚠️ Vas a lanzar un pentest. Revisa y confirma.\n\n" +
      `🎯 Target: ${target}\n` +
      BRIEF_MARK + brief +
      BRIEF_END + " ¿Más contexto para el agente? Respóndeme a este mensaje con las notas.\n" +
      "⚙️ Perfil para orientar el escaneo. ¿Lanzo?",
    reply_markup: confirmKb(),
  };
}
// Extrae el encargo del texto de la tarjeta (entre el marcador y el pie 💬).
function extractBrief(text) {
  const i = text.indexOf(BRIEF_MARK);
  if (i < 0) return null;
  let b = text.slice(i + BRIEF_MARK.length);
  const j = b.indexOf(BRIEF_END);
  if (j >= 0) b = b.slice(0, j);
  return b.trim();
}
// Añade/reemplaza la línea de Perfil en el encargo (no se apilan perfiles).
function applyProfile(brief, key) {
  const kept = brief.split("\n").filter((l) => !/^Perfil:/i.test(l.trim()));
  return (kept.join("\n").trim() + "\n" + PROFILES[key]).trim();
}

// ============================================================
// OBJETIVOS (allowlist) — leer/añadir/quitar desde el chat
// ============================================================
async function sendTargetPicker(env, send) {
  const list = await readAllowlist(env);
  if (list === null) return send("No pude leer la lista de objetivos (allowlist.txt). Revisa GH_TOKEN/REPO.");
  const rows = list.slice(0, 20).map((e) => [{ text: `🎯 ${e}`, callback_data: `t:${e}` }]);
  rows.push([{ text: "✍️ Escribir URL libre", callback_data: "freeurl" }]);
  rows.push([{ text: "« Menú", callback_data: "menu" }]);
  return send(
    list.length ? "🎯 Elige un objetivo autorizado (o escribe una URL libre):"
                : "No hay objetivos autorizados aún. Añade uno en 📋 Objetivos, o escribe una URL libre.",
    { reply_markup: { inline_keyboard: rows } });
}

async function sendTargets(env, send) {
  const list = await readAllowlist(env);
  if (list === null) return send("📋 No pude leer allowlist.txt. Revisa GH_TOKEN (Contents) y REPO.");
  const body = list.length ? list.map((e) => `• ${e}`).join("\n") : "(vacía)";
  return send("📋 Objetivos autorizados (dominio + subdominios / IP):\n" + body, {
    reply_markup: { inline_keyboard: [
      [{ text: "➕ Añadir", callback_data: "addt" }, { text: "🗑️ Quitar", callback_data: "delt" }],
      [{ text: "« Menú", callback_data: "menu" }]] } });
}

async function sendTargetsToRemove(env, send) {
  const list = await readAllowlist(env);
  if (list === null) return send("No pude leer allowlist.txt.");
  if (!list.length) return send("La allowlist está vacía, no hay nada que quitar.");
  const rows = list.slice(0, 20).map((e) => [{ text: `🗑️ ${e}`, callback_data: `rm:${e}` }]);
  rows.push([{ text: "« Menú", callback_data: "menu" }]);
  return send("Elige el objetivo a quitar:", { reply_markup: { inline_keyboard: rows } });
}

async function readAllowlist(env) {
  const f = await ghGetFile(env, "allowlist.txt");
  if (!f) return null;
  return f.content.split("\n").map((s) => s.trim()).filter((s) => s && !s.startsWith("#"));
}
async function allowlistAdd(env, host) {
  const f = await ghGetFile(env, "allowlist.txt");
  if (!f) return "err";
  const present = f.content.split("\n").map((s) => s.trim()).filter(Boolean);
  if (present.includes(host)) return "dup";
  const nc = f.content.replace(/\n*$/, "") + "\n" + host + "\n";
  return (await ghPutFile(env, "allowlist.txt", nc, f.sha, `allowlist: + ${host} (via Telegram)`)) ? "ok" : "err";
}
async function allowlistRemove(env, host) {
  const f = await ghGetFile(env, "allowlist.txt");
  if (!f) return "err";
  const lines = f.content.split("\n");
  if (!lines.some((l) => l.trim() === host)) return "miss";
  const kept = lines.filter((l) => l.trim() !== host);
  return (await ghPutFile(env, "allowlist.txt", kept.join("\n"), f.sha, `allowlist: - ${host} (via Telegram)`)) ? "ok" : "err";
}

// Normaliza a host válido (dominio o IPv4); rechaza basura. Quita esquema/puerto/ruta.
function sanitizeHost(s) {
  s = s.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s.split(".").every((o) => +o <= 255) ? s : null;
  if (s.includes(".") && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(s)) return s;
  return null;
}
function entryToUrl(e) {
  if (/^https?:\/\//i.test(e)) return e;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(e)) return `http://${e}`;
  return `https://${e}`;
}

// ============================================================
// Hallazgos (Fase 2): releer un hallazgo + encargo de seguimiento
// ============================================================
function parseFinding(text, id, mark) {
  let line = null;
  if (mark) {
    const i = text.indexOf(mark);
    if (i >= 0) line = (text.slice(i + mark.length).split("\n\n")[0] || "").trim();
  } else {
    const re = new RegExp("^#" + id + "\\b.*$", "m");
    const mm = text.match(re);
    if (mm) line = mm[0].trim();
  }
  if (!line) return null;
  const um = line.match(/https?:\/\/[^\s]+/i);
  if (!um) return null;
  const url = um[0];
  let titulo = line;
  const rb = line.indexOf("] ");
  if (rb >= 0) titulo = line.slice(rb + 2);
  titulo = titulo.replace(url, "").replace(/\s*[—–-]\s*$/, "").trim() || `hallazgo #${id}`;
  return { id, line, titulo, url };
}
function followupBrief(action, id, f) {
  const instruccion = action === "escalar"
    ? "ESCALA el impacto de este hallazgo YA detectado con las técnicas necesarias, SIN re-escanear " +
      "todo el objetivo y SIN DoS/stress ni destrucción/manipulación de datos (solo lo necesario para demostrar impacto)."
    : "VERIFICA si este hallazgo YA detectado es real, con una PoC mínima y NO destructiva. No re-escanees todo el objetivo.";
  return (
    `Seguimiento dirigido (${action}) del hallazgo #${id}.\n` +
    `target: ${f.url}\n` +
    `Hallazgo: ${f.titulo}\n` +
    `Instrucción: ${instruccion}\n` +
    `Céntrate SOLO en este hallazgo y su componente. Escribe report.md con el resultado ` +
    `(confirmado / no reproducible) y la PoC en crudo.`
  );
}

// ============================================================
// Menú / ayuda
// ============================================================
function sendMenu(env, send) {
  setCommands(env);
  return send("🛡️ Nemesis — consola\nElige una opción, o escríbeme el encargo con la URL del objetivo.", {
    reply_markup: MENU_KB,
  });
}
async function sendHelp(env, send) {
  const list = await readAllowlist(env);
  const scope = list === null ? "(no pude leerla)" : (list.length ? list.map((e) => `• ${e}`).join("\n") : "(vacía)");
  return send(
    "🤖 Cómo usarme:\n\n" +
    "• 🎯 Nuevo escaneo: elige un objetivo autorizado (o URL libre). Antes de lanzar puedes:\n" +
    "   – ⚙️ Perfil (rápido / profundo / solo web / chatbot / VDP-seguro)\n" +
    "   – 💬 Responder a la tarjeta con NOTAS para que el agente las tenga en cuenta.\n" +
    "• 📋 Objetivos: ver, añadir o quitar dominios autorizados (con confirmación).\n" +
    "• Alcance multi-host por escaneo: añade una línea «alcance: a.com, *.b.com, 10.0.0.0/24» " +
    "en el encargo (o en las notas) y ESE escaneo podrá tocar esos hosts. Es efímero, no toca el repo.\n" +
    "• 🗂️ Historial / 📊 Estado: últimos pentests y qué corre ahora.\n" +
    "• Al terminar cada corrida te llegan el informe y botones [Verificar]/[Escalar] por hallazgo.\n\n" +
    "🛡️ Alcance autorizado ahora mismo:\n" + scope + "\n\n" +
    "Reglas: solo activos de esta lista. Nada de DoS/stress ni destrucción de datos; el perfil «VDP-seguro» lo refuerza."
  );
}

// ============================================================
// GitHub
// ============================================================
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
async function ghGetFile(env, path) {
  const r = await gh(env, `/repos/${env.REPO}/contents/${path}`);
  if (!r.ok) return null;
  const j = await r.json();
  try { return { sha: j.sha, content: b64decode(j.content || "") }; } catch { return null; }
}
async function ghPutFile(env, path, content, sha, message) {
  const r = await gh(env, `/repos/${env.REPO}/contents/${path}`, {
    method: "PUT",
    body: JSON.stringify({ message, content: b64encode(content), sha }),
  });
  return r.ok;
}
function b64decode(s) { return atob(String(s).replace(/\s/g, "")); }
function b64encode(s) { return btoa(s); }

async function dispatch(env, brief, target) {
  const r = await gh(env, `/repos/${env.REPO}/dispatches`, {
    method: "POST",
    body: JSON.stringify({ event_type: "telegram-scan", client_payload: { brief, target } }),
  });
  return r.status === 204;
}
async function listRuns(env, n = 10) {
  const r = await gh(env, `/repos/${env.REPO}/actions/workflows/agentic-pentest.yml/runs?per_page=${n}`);
  if (!r.ok) return null;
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
  if (runs === null) return send("🗂️ No pude leer el historial. Falta permiso 'Actions: Read' en el GH_TOKEN.");
  if (!runs.length) return send("🗂️ Aún no hay historial.");
  const lines = runs.map((x) => {
    const when = (x.created_at || "").replace("T", " ").replace("Z", "").slice(0, 16);
    return `${emoji(x)} ${when} — <a href="${x.html_url}">${esc(x.display_title)}</a>`;
  });
  return send("🗂️ Últimos pentests:\n" + lines.join("\n"), { parse_mode: "HTML" });
}

// ============================================================
// Telegram helpers
// ============================================================
function api(env, method, body) {
  return fetch(TG(env.BOT_TOKEN, method), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}
function editMsg(env, message_id, text, extra = {}) {
  return api(env, "editMessageText", { chat_id: env.CHAT_ID, message_id, text, disable_web_page_preview: true, ...extra });
}
function editKb(env, message_id, reply_markup) {
  return api(env, "editMessageReplyMarkup", { chat_id: env.CHAT_ID, message_id, reply_markup });
}
function setCommands(env) {
  return api(env, "setMyCommands", {
    commands: [
      { command: "menu", description: "Menú principal" },
      { command: "nuevo", description: "Nuevo escaneo (elige objetivo)" },
      { command: "objetivos", description: "Ver/añadir/quitar objetivos autorizados" },
      { command: "scan", description: "Lanzar pentest (incluye la URL)" },
      { command: "history", description: "Historial de pentests" },
      { command: "status", description: "¿Hay algo corriendo?" },
      { command: "help", description: "Ayuda / alcance" },
    ],
  });
}
