// ============================================================
// Cloudflare Worker — webhook de Telegram para el pentest agéntico.
// Responde al instante y dispara el pentest vía repository_dispatch en GitHub.
//
// STATELESS (sin base de datos): el ENCARGO vive dentro del propio mensaje-tarjeta
// (bloque <pre>). Cada acción (lanzar, perfil, contexto) LEE el encargo de la tarjeta,
// lo modifica y RE-EDITA la tarjeta en el sitio. El contexto se añade respondiendo a la
// tarjeta; el bot absorbe la nota y BORRA el mensaje del usuario (efecto "sub-campo").
//
// Variables (Settings -> Variables and Secrets del Worker, como Secret):
//   BOT_TOKEN, CHAT_ID, GH_TOKEN (PAT con Contents:write + Actions:read), REPO,
//   WEBHOOK_SECRET
// ============================================================

const TG = (t, m) => `https://api.telegram.org/bot${t}/${m}`;
const BRIEF_MARK = "📤 Encargo:";        // línea previa al bloque del encargo (texto plano)
const FOOT_SCAN = "➕ «Contexto»: responde a este mensaje con una nota · ⚙️ «Perfil»";
const FOOT_FUP  = "➕ «Contexto»: responde a este mensaje con una nota";
const ADD_SENTINEL = "🆕 Autorizar objetivo";
const URL_SENTINEL = "✍️ Pega la URL";
const CTX_SENTINEL = "✍️ Contexto para el agente";
const RECON_SENTINEL = "🔎 Dominio raíz a reconocer";

const SEV = { "Crítica": "🔴", "Alta": "🟠", "Media": "🟡", "Baja": "🔵", "Informativa": "⚪" };
const PROFILE_SHORT = {
  rapido: "Rápido", profundo: "Profundo", web: "Solo web", chatbot: "Chatbot/SPA", vdp: "VDP-seguro",
  rpasivo: "Pasivo", restandar: "Estándar", rruidoso: "Ruidoso",
};
const PROFILE_FULL = {
  rapido: "Perfil: RÁPIDO — prioriza hallazgos de alto impacto y rápidos; no hace falta ser exhaustivo.",
  profundo: "Perfil: PROFUNDO — primera pasada a fondo, sin límite de técnica; agota la superficie.",
  web: "Perfil: SOLO WEB — céntrate en la app web; omite nmap, infraestructura y TLS.",
  chatbot: "Perfil: CHATBOT/SPA — es una app con chatbot/IA o SPA; céntrate en la app y su lógica (prompt injection, excessive agency, etc.).",
  vdp: "Perfil: VDP PRODUCCIÓN-SEGURO — NO DoS ni stress, NO métodos destructivos (sin PUT/DELETE/PATCH que cambien estado), ritmo contenido y solo PoC mínima necesaria.",
  // Perfiles de RECON (recon.sh los detecta por la palabra: Pasivo/Estándar/Ruidoso)
  rpasivo: "Perfil: Pasivo — solo descubrimiento pasivo (crt.sh/OSINT); no se tocan los hosts.",
  restandar: "Perfil: Estándar — enumeración + sondeo ligero no destructivo.",
  rruidoso: "Perfil: Ruidoso — enumeración completa + brute/content discovery agresivo (solo autorizado).",
};
const PROFILE_ROWS = [
  [{ text: "⚡ Rápido", callback_data: "pf:rapido" }, { text: "🔬 Profundo", callback_data: "pf:profundo" }],
  [{ text: "🌐 Solo web", callback_data: "pf:web" }, { text: "🤖 Chatbot", callback_data: "pf:chatbot" }],
  [{ text: "🛡️ VDP-seguro", callback_data: "pf:vdp" }],
  [{ text: "« Volver", callback_data: "pfback" }],
];
const RECON_PROFILE_ROWS = [
  [{ text: "🤫 Pasivo", callback_data: "pf:rpasivo" }, { text: "🔎 Estándar", callback_data: "pf:restandar" }],
  [{ text: "💥 Ruidoso", callback_data: "pf:rruidoso" }],
  [{ text: "« Volver", callback_data: "pfback" }],
];
const INSTR = {
  verificar: "VERIFICA si este hallazgo YA detectado es real, con una PoC mínima y NO destructiva. No re-escanees todo el objetivo.",
  escalar: "ESCALA el impacto de este hallazgo YA detectado con las técnicas necesarias, SIN re-escanear todo el objetivo y SIN DoS/stress ni destrucción de datos.",
  repetir: "REPITE la prueba sobre este hallazgo (p.ej. tras un bloqueo WAF/rate-limit), de forma no destructiva.",
};

const MENU_KB = {
  inline_keyboard: [
    [{ text: "🎯 Nuevo escaneo", callback_data: "new" }, { text: "🔎 Recon", callback_data: "recon" }],
    [{ text: "📋 Objetivos", callback_data: "targets" }, { text: "📊 Estado", callback_data: "status" }],
    [{ text: "🗂️ Historial", callback_data: "history" }, { text: "❓ Ayuda / Alcance", callback_data: "help" }],
  ],
};

export default {
  async fetch(request, env, ctx) {
    if (request.method !== "POST") return new Response("ok");
    const secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token");
    if (!env.WEBHOOK_SECRET || secret !== env.WEBHOOK_SECRET) return new Response("forbidden", { status: 403 });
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
  if (update.callback_query) return onCallback(update.callback_query, env);
  return onMessage(update.message || {}, env);
}

// ---------- utilidades ----------
function h(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
const send = (env, text, kb) => api(env, "sendMessage", pm({ chat_id: env.CHAT_ID, text, disable_web_page_preview: true, ...(kb ? { reply_markup: kb } : {}) }));
const edit = (env, id, text, kb) => api(env, "editMessageText", pm({ chat_id: env.CHAT_ID, message_id: id, text, disable_web_page_preview: true, reply_markup: kb || { inline_keyboard: [] } }));
const editKb = (env, id, kb) => api(env, "editMessageReplyMarkup", { chat_id: env.CHAT_ID, message_id: id, reply_markup: kb });
const del = (env, id) => api(env, "deleteMessage", { chat_id: env.CHAT_ID, message_id: id });
const ans = (env, id, text, alert) => api(env, "answerCallbackQuery", { callback_query_id: id, ...(text ? { text } : {}), ...(alert ? { show_alert: true } : {}) });
function pm(o) { return { parse_mode: "HTML", ...o }; }
function api(env, method, body) {
  return fetch(TG(env.BOT_TOKEN, method), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

// ---------- tarjetas (el encargo vive en el <pre>) ----------
function scanKb() {
  return { inline_keyboard: [
    [{ text: "✅ Lanzar", callback_data: "go" }, { text: "❌ Cancelar", callback_data: "cancel" }],
    [{ text: "⚙️ Perfil", callback_data: "prof" }, { text: "➕ Contexto", callback_data: "ctx" }],
  ] };
}
function fupKb(kind) {
  const lbl = kind === "verificar" ? "✅ Lanzar verificación" : kind === "escalar" ? "✅ Lanzar escalado" : "✅ Repetir prueba";
  return { inline_keyboard: [
    [{ text: lbl, callback_data: "fgo" }, { text: "❌ Cancelar", callback_data: "cancel" }],
    [{ text: "➕ Contexto", callback_data: "ctx" }],
  ] };
}
function reconKb() {
  return { inline_keyboard: [
    [{ text: "✅ Lanzar recon", callback_data: "go" }, { text: "❌ Cancelar", callback_data: "cancel" }],
    [{ text: "⚙️ Perfil", callback_data: "prof" }, { text: "➕ Contexto", callback_data: "ctx" }],
  ] };
}
function cardText(brief) {
  const kind = kindOf(brief);
  if (kind === "recon")
    return `<b>🔎 Confirmar reconocimiento</b>\n${BRIEF_MARK}\n<pre>${h(brief)}</pre>\n${FOOT_SCAN}`;
  if (kind === "scan")
    return `<b>⚠️ Confirmar pentest</b>\n${BRIEF_MARK}\n<pre>${h(brief)}</pre>\n${FOOT_SCAN}`;
  return `<b>🔁 Confirmar ${kind} · hallazgo</b>\n${BRIEF_MARK}\n<pre>${h(brief)}</pre>\n${FOOT_FUP}`;
}
function cardKb(brief) {
  const k = kindOf(brief);
  if (k === "recon") return reconKb();
  return k === "scan" ? scanKb() : fupKb(k);
}
function cursoText(brief) {
  const recon = kindOf(brief) === "recon";
  const title = recon ? "🔎 Recon en curso" : "🛡️ Pentest en curso";
  const foot = recon ? "Te enviaré la superficie rankeada al finalizar." : "Te enviaré el informe al finalizar.";
  return `<b>${title}</b>\n${BRIEF_MARK}\n<pre>${h(brief)}</pre>\n${foot}`;
}
// Extrae el encargo del texto PLANO de una tarjeta (lo que Telegram devuelve sin etiquetas).
function extractBrief(text) {
  const i = text.indexOf(BRIEF_MARK);
  if (i < 0) return null;
  let b = text.slice(i + BRIEF_MARK.length).replace(/^\n/, "");
  const j = b.indexOf("\n➕");
  if (j >= 0) b = b.slice(0, j);
  return b.trim();
}
function kindOf(brief) {
  if (/Reconocimiento del dominio/i.test(brief)) return "recon";
  const m = brief.match(/Seguimiento dirigido \((verificar|escalar|repetir)\)/i);
  return m ? m[1].toLowerCase() : "scan";
}
// Encargo de RECON a partir de un dominio (lo detecta kindOf por "Reconocimiento del dominio").
function reconBriefOf(input) {
  const host = sanitizeHost(input);
  if (!host) return null;
  // "Reconocimiento del dominio" lo detecta kindOf; el resto deja claro QUÉ cubre el recon.
  return "Reconocimiento del dominio raíz " + host + " y TODOS sus subdominios (*." + host + ")." +
    "\nRecon COMPLETO: enumerar subdominios + evaluar cada host vivo (incl. el propio sitio): " +
    "liveness, tecnología, contenido/endpoints, exposición; y RANKEAR por probabilidad de vuln." +
    "\ntarget: https://" + host + "\nPerfil: Estándar";
}
function targetOf(brief) {
  const m = brief.match(/^[ \t]*(?:target|objetivo)[ \t]*:[ \t]*(https?:\/\/\S+)/im) || brief.match(/https?:\/\/\S+/i);
  return m ? (m[1] || m[0]) : "";
}
function setProfile(brief, k) {
  const lines = brief.split("\n").filter((l) => !/^\s*Perfil:/i.test(l));
  const idx = lines.findIndex((l) => /^\s*target\s*:/i.test(l));
  if (idx >= 0) lines.splice(idx + 1, 0, PROFILE_FULL[k]); else lines.push(PROFILE_FULL[k]);
  return lines.join("\n");
}
function addContext(brief, note) { return brief + "\nContexto adicional: " + note.trim(); }

// ---------- BOTONES ----------
async function onCallback(cq, env) {
  const data = cq.data || "";
  const mid = cq.message?.message_id;
  const ctext = cq.message?.text || "";

  if (data === "cancel") { await ans(env, cq.id); return edit(env, mid, "❌ Cancelado. No se lanzó nada.", null); }

  // Lanzar: pentest (go/scan), seguimiento (fgo) o recon (go sobre una tarjeta de recon)
  if (data === "go" || data === "fgo") {
    await ans(env, cq.id);
    const brief = extractBrief(ctext);
    if (!brief) return edit(env, mid, "⚠️ No pude leer el encargo. Reenvíalo, por favor.", null);
    const target = targetOf(brief);
    if (!target) return edit(env, mid, "⚠️ El encargo no tiene objetivo.", null);
    const bk = kindOf(brief);
    await edit(env, mid, cursoText(brief), null);                 // la tarjeta pasa a "en curso"
    const ok = bk === "recon"
      ? await dispatchRecon(env, brief, target, mid)
      : await dispatch(env, brief, target, data === "fgo" ? "followup" : "scan", mid);
    if (!ok) await edit(env, mid, cursoText(brief) + "\n\n❌ No pude disparar. Revisa GH_TOKEN (Contents:write) y REPO.", null);
    return;
  }

  // Perfil: abre sub-teclado (pentest o recon según el tipo de tarjeta) y aplica in-place
  if (data === "prof") {
    await ans(env, cq.id);
    const rows = kindOf(extractBrief(ctext) || "") === "recon" ? RECON_PROFILE_ROWS : PROFILE_ROWS;
    return editKb(env, mid, { inline_keyboard: rows });
  }
  if (data === "pfback") { await ans(env, cq.id); return editKb(env, mid, cardKb(extractBrief(ctext) || "")); }
  if (data.startsWith("pf:")) {
    const k = data.slice(3);
    const brief = extractBrief(ctext);
    if (!brief || !PROFILE_FULL[k]) { await ans(env, cq.id); return editKb(env, mid, cardKb(brief || "")); }
    const nb = setProfile(brief, k);
    await ans(env, cq.id, "⚙️ Perfil: " + PROFILE_SHORT[k]);
    return edit(env, mid, cardText(nb), cardKb(nb));
  }

  // Contexto: abre el teclado en modo respuesta (force_reply). El prompt lleva el id de la
  // tarjeta y su encargo actual, para añadir la nota y re-editar la tarjeta al recibir la respuesta.
  if (data === "ctx") {
    await ans(env, cq.id);
    const brief = extractBrief(ctext) || "";
    return send(env, `${CTX_SENTINEL}\nResponde a este mensaje con tu nota; la añado al encargo.\n<pre>${h(brief)}</pre>\n⟦#${mid}⟧`,
      { force_reply: true, input_field_placeholder: "tu nota para el agente…" });
  }

  // Acciones por hallazgo -> abre una tarjeta de seguimiento
  if (data.startsWith("v:") || data.startsWith("e:") || data.startsWith("rp:")) {
    await ans(env, cq.id);
    const action = data.startsWith("v:") ? "verificar" : data.startsWith("e:") ? "escalar" : "repetir";
    const id = data.slice(data.indexOf(":") + 1);
    const f = parseFinding(ctext, id);
    if (!f || !f.url) return send(env, `⚠️ No pude releer el hallazgo #${id} (sin URL). Usa 🗂️ Historial → 🧩 Hallazgos.`);
    const brief = `Seguimiento dirigido (${action}) del hallazgo #${f.id}.\ntarget: ${f.url}\nHallazgo: ${f.titulo}\nInstrucción: ${INSTR[action]}`;
    return send(env, cardText(brief), cardKb(brief));
  }

  // Historial -> recuperar hallazgos de una corrida pasada (mini-workflow)
  if (data.startsWith("acc:")) {
    const run = data.slice(4);
    await ans(env, cq.id);
    await send(env, "⏳ Recuperando hallazgos de la corrida #" + run + "…");
    const ok = await dispatchResend(env, run);
    if (!ok) await send(env, "❌ No pude recuperar. Revisa el PAT (Actions:read) y REPO.");
    return;
  }

  // Objetivos (allowlist)
  if (data === "targets") { await ans(env, cq.id); return sendTargets(env); }
  if (data === "addt") { await ans(env, cq.id); return send(env, ADD_SENTINEL + " — respóndeme con el dominio o IP a añadir (p.ej. ejemplo.edu):", { force_reply: true, input_field_placeholder: "ejemplo.edu" }); }
  if (data === "delt") { await ans(env, cq.id); return sendTargetsToRemove(env); }
  if (data.startsWith("rm:")) { await ans(env, cq.id); const e = data.slice(3); return edit(env, mid, `🗑️ ¿Quitar «${h(e)}» de la allowlist?`, { inline_keyboard: [[{ text: "✅ Quitar", callback_data: "rd:" + e }, { text: "❌ Cancelar", callback_data: "cancel" }]] }); }
  if (data.startsWith("rd:")) { await ans(env, cq.id); const e = data.slice(3); const r = await allowlistRemove(env, e); return edit(env, mid, r === "ok" ? `🗑️ Quitado «${h(e)}».` : r === "miss" ? `ℹ️ «${h(e)}» ya no estaba.` : "❌ No pude editar allowlist.txt.", null); }
  if (data.startsWith("aa:")) { await ans(env, cq.id); const d = data.slice(3); const r = await allowlistAdd(env, d); return edit(env, mid, r === "ok" ? `✅ Autorizado: «${h(d)}».` : r === "dup" ? `ℹ️ «${h(d)}» ya estaba.` : "❌ No pude editar allowlist.txt.", null); }

  if (data === "new") { await ans(env, cq.id); return sendPicker(env); }
  if (data === "recon") { await ans(env, cq.id); return send(env, RECON_SENTINEL + " (ej. ejemplo.edu). Enumera subdominios y los rankea por probabilidad de vuln:", { force_reply: true, input_field_placeholder: "ejemplo.edu" }); }
  if (data === "freeurl") { await ans(env, cq.id); return send(env, URL_SENTINEL + " del objetivo (puedes añadir notas en el mismo mensaje):", { force_reply: true, input_field_placeholder: "http://… + notas" }); }
  if (data.startsWith("t:")) { await ans(env, cq.id); const url = entryToUrl(data.slice(2)); const brief = "target: " + url; return send(env, cardText(brief), cardKb(brief)); }
  if (data === "history") { await ans(env, cq.id); return sendHistory(env); }
  if (data === "status") { await ans(env, cq.id); return sendStatus(env); }
  if (data === "help") { await ans(env, cq.id); return sendHelp(env); }
  if (data === "menu") { await ans(env, cq.id); return sendMenu(env); }
  await ans(env, cq.id);
  return sendMenu(env);
}

// ---------- MENSAJES ----------
async function onMessage(message, env) {
  const text = (message.text || "").trim();
  if (!text) return;
  const r = message.reply_to_message;

  // (a0) Respuesta al force_reply de «➕ Contexto»: el prompt lleva ⟦#id⟧ + el encargo.
  if (r && r.text && r.text.includes(CTX_SENTINEL)) {
    const mm = r.text.match(/⟦#(\d+)⟧/);
    const im = r.text.indexOf("⟦#");
    const brief = (im >= 0 ? r.text.slice(0, im) : r.text).split("\n").slice(2).join("\n").trim();
    if (mm && brief) {
      const nb = addContext(brief, text);
      await edit(env, Number(mm[1]), cardText(nb), cardKb(nb));
      await del(env, message.message_id);   // borra la nota del usuario
      await del(env, r.message_id);          // borra el prompt
      return;
    }
  }
  // (a) Respuesta DIRECTA a una TARJETA -> añadir contexto y borrar el mensaje del usuario.
  if (r && r.text && r.text.includes(BRIEF_MARK)) {
    const brief = extractBrief(r.text);
    if (brief) {
      const nb = addContext(brief, text);
      await edit(env, r.message_id, cardText(nb), cardKb(nb));
      await del(env, message.message_id);
      return;
    }
  }
  // (b) Respuesta a force_reply de "añadir objetivo".
  if (r && r.text && r.text.includes(ADD_SENTINEL)) {
    const host = sanitizeHost(text);
    if (!host) return send(env, "⚠️ Eso no parece un dominio o IP válido. Ej: ejemplo.edu o 10.0.0.5");
    return send(env, `➕ ¿AUTORIZAR escaneos contra «${h(host)}»? Se añadirá a la allowlist.`, { inline_keyboard: [[{ text: "✅ Autorizar", callback_data: "aa:" + host }, { text: "❌ Cancelar", callback_data: "cancel" }]] });
  }
  // (c) Respuesta a force_reply de "URL libre".
  if (r && r.text && r.text.includes(URL_SENTINEL)) {
    if (!/https?:\/\/[^\s]+/i.test(text)) return send(env, "No veo una URL. Incluye el http(s)://objetivo.");
    const brief = normalizeFreeBrief(text);
    return send(env, cardText(brief), cardKb(brief));
  }
  // (d) Respuesta a force_reply de "Recon" -> tarjeta de reconocimiento.
  if (r && r.text && r.text.includes(RECON_SENTINEL)) {
    const brief = reconBriefOf(text);
    if (!brief) return send(env, "⚠️ Eso no parece un dominio válido. Ej: ejemplo.edu");
    return send(env, cardText(brief), cardKb(brief));
  }

  const low = text.toLowerCase();
  if (low === "/start" || low.startsWith("/menu")) return sendMenu(env);
  if (low.startsWith("/nuevo")) return sendPicker(env);
  if (low.startsWith("/recon")) {
    const d = text.replace(/^\/recon@?\S*/i, "").trim();
    if (!d) return send(env, RECON_SENTINEL + " (ej. ejemplo.edu):", { force_reply: true, input_field_placeholder: "ejemplo.edu" });
    const brief = reconBriefOf(d);
    if (!brief) return send(env, "⚠️ Eso no parece un dominio válido. Ej: ejemplo.edu");
    return send(env, cardText(brief), cardKb(brief));
  }
  if (low.startsWith("/objetivos")) return sendTargets(env);
  if (low.startsWith("/help") || low.startsWith("/alcance")) return sendHelp(env);
  if (low.startsWith("/status")) return sendStatus(env);
  if (low.startsWith("/history")) return sendHistory(env);

  let body = text;
  if (low.startsWith("/scan")) body = text.replace(/^\/scan@?\S*/i, "").trim();
  if (!/https?:\/\/[^\s]+/i.test(body)) return send(env, "No veo una URL en tu mensaje. Usa 🎯 Nuevo escaneo (/menu), o escribe el http(s)://objetivo.");
  const brief = normalizeFreeBrief(body);
  return send(env, cardText(brief), cardKb(brief));
}

// Texto libre -> encargo con línea target: (y el resto como contexto, sin duplicar la URL).
function normalizeFreeBrief(text) {
  const m = text.match(/https?:\/\/[^\s]+/i);
  const url = m[0];
  const rest = text.replace(url, "").trim().replace(/^[—\-:·]\s*/, "").trim();
  return "target: " + url + (rest ? "\nContexto adicional: " + rest : "");
}

// ---------- hallazgos (parse del mensaje de la workflow) ----------
function parseFinding(text, id) {
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const mm = lines[i].match(/#(\d+)\s*·\s*(\S+)/);
    if (mm && mm[1] === String(id)) {
      const titulo = (lines[i + 1] || "").trim();
      const url = ((lines[i + 2] || "").match(/https?:\/\/\S+/) || [""])[0];
      return { id: String(id), sev: mm[2], titulo, url };
    }
  }
  return null;
}

// ---------- menú / objetivos / ayuda ----------
function sendMenu(env) {
  setCommands(env);
  return send(env, "🛡️ <b>Nemesis — consola</b>\nElige una opción, o escríbeme el encargo con la URL del objetivo.", MENU_KB);
}
async function sendPicker(env) {
  const list = await readAllowlist(env);
  if (list === null) return send(env, "No pude leer la lista de objetivos (allowlist.txt). Revisa GH_TOKEN/REPO.");
  const rows = list.slice(0, 20).map((e) => [{ text: "🎯 " + e, callback_data: "t:" + e }]);
  rows.push([{ text: "✍️ Escribir URL libre", callback_data: "freeurl" }]);
  rows.push([{ text: "« Menú", callback_data: "menu" }]);
  return send(env, list.length ? "🎯 Elige un objetivo autorizado (o escribe una URL libre):" : "No hay objetivos autorizados aún. Añade uno en 📋 Objetivos, o escribe una URL libre.", { inline_keyboard: rows });
}
async function sendTargets(env) {
  const list = await readAllowlist(env);
  if (list === null) return send(env, "📋 No pude leer allowlist.txt. Revisa GH_TOKEN (Contents) y REPO.");
  const body = list.length ? list.map((e) => "• " + h(e)).join("\n") : "(vacía)";
  return send(env, "📋 <b>Objetivos autorizados</b> (dominio + subdominios / IP):\n" + body, { inline_keyboard: [[{ text: "➕ Añadir", callback_data: "addt" }, { text: "🗑️ Quitar", callback_data: "delt" }], [{ text: "« Menú", callback_data: "menu" }]] });
}
async function sendTargetsToRemove(env) {
  const list = await readAllowlist(env);
  if (list === null) return send(env, "No pude leer allowlist.txt.");
  if (!list.length) return send(env, "La allowlist está vacía, no hay nada que quitar.");
  const rows = list.slice(0, 20).map((e) => [{ text: "🗑️ " + e, callback_data: "rm:" + e }]);
  rows.push([{ text: "« Menú", callback_data: "menu" }]);
  return send(env, "Elige el objetivo a quitar:", { inline_keyboard: rows });
}
async function sendHelp(env) {
  const list = await readAllowlist(env);
  const scope = list === null ? "(no pude leerla)" : (list.length ? list.map((e) => "• " + h(e)).join("\n") : "(vacía)");
  return send(env,
    "🤖 <b>Cómo usarme</b>\n\n" +
    "• <b>🎯 Nuevo escaneo</b>: elige objetivo (o URL libre). En la tarjeta puedes ⚙️ Perfil y ➕ Contexto (respondiéndole con notas).\n" +
    "• <b>📋 Objetivos</b>: ver/añadir/quitar dominios autorizados.\n" +
    "• <b>🗂️ Historial</b> → 🧩 Hallazgos de corridas pasadas.\n" +
    "• Al terminar llega el informe y botones por hallazgo (🔍 Verificar / ⬆️ Escalar).\n\n" +
    "🛡️ <b>Alcance autorizado</b>:\n" + scope + "\n\n" +
    "Reglas: solo activos de esta lista. Nada de DoS/stress ni destrucción de datos; el perfil «VDP-seguro» lo refuerza.");
}

// ---------- GitHub ----------
function gh(env, path, init = {}) {
  return fetch(`https://api.github.com${path}`, { ...init, headers: { Authorization: `Bearer ${env.GH_TOKEN}`, Accept: "application/vnd.github+json", "User-Agent": "nemesis-telegram-worker", ...(init.headers || {}) } });
}
async function dispatch(env, brief, target, kind, statusMsgId) {
  const r = await gh(env, `/repos/${env.REPO}/dispatches`, { method: "POST", body: JSON.stringify({ event_type: "telegram-scan", client_payload: { brief, target, kind, status_msg_id: statusMsgId } }) });
  return r.status === 204;
}
async function dispatchResend(env, runId) {
  const r = await gh(env, `/repos/${env.REPO}/dispatches`, { method: "POST", body: JSON.stringify({ event_type: "resend-findings", client_payload: { run_id: runId } }) });
  return r.status === 204;
}
async function dispatchRecon(env, brief, target, statusMsgId) {
  const r = await gh(env, `/repos/${env.REPO}/dispatches`, { method: "POST", body: JSON.stringify({ event_type: "telegram-recon", client_payload: { brief, target, status_msg_id: statusMsgId } }) });
  return r.status === 204;
}
async function ghGetFile(env, path) {
  const r = await gh(env, `/repos/${env.REPO}/contents/${path}`);
  if (!r.ok) return null;
  const j = await r.json();
  try { return { sha: j.sha, content: b64decode(j.content || "") }; } catch { return null; }
}
async function ghPutFile(env, path, content, sha, message) {
  const r = await gh(env, `/repos/${env.REPO}/contents/${path}`, { method: "PUT", body: JSON.stringify({ message, content: b64encode(content), sha }) });
  return r.ok;
}
function b64decode(s) { return atob(String(s).replace(/\s/g, "")); }
function b64encode(s) { return btoa(s); }

async function readAllowlist(env) {
  const f = await ghGetFile(env, "allowlist.txt");
  if (!f) return null;
  return f.content.split("\n").map((s) => s.trim()).filter((s) => s && !s.startsWith("#"));
}
async function allowlistAdd(env, host) {
  const f = await ghGetFile(env, "allowlist.txt");
  if (!f) return "err";
  if (f.content.split("\n").map((s) => s.trim()).filter(Boolean).includes(host)) return "dup";
  const nc = f.content.replace(/\n*$/, "") + "\n" + host + "\n";
  return (await ghPutFile(env, "allowlist.txt", nc, f.sha, `allowlist: + ${host} (via Telegram)`)) ? "ok" : "err";
}
async function allowlistRemove(env, host) {
  const f = await ghGetFile(env, "allowlist.txt");
  if (!f) return "err";
  const lines = f.content.split("\n");
  if (!lines.some((l) => l.trim() === host)) return "miss";
  return (await ghPutFile(env, "allowlist.txt", lines.filter((l) => l.trim() !== host).join("\n"), f.sha, `allowlist: - ${host} (via Telegram)`)) ? "ok" : "err";
}
function sanitizeHost(s) {
  s = s.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s.split(".").every((o) => +o <= 255) ? s : null;
  if (s.includes(".") && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(s)) return s;
  return null;
}
function entryToUrl(e) {
  if (/^https?:\/\//i.test(e)) return e;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(e)) return "http://" + e;
  return "https://" + e;
}

async function listRuns(env, n = 10) {
  const r = await gh(env, `/repos/${env.REPO}/actions/workflows/agentic-pentest.yml/runs?per_page=${n}`);
  if (!r.ok) return null;
  const j = await r.json();
  return j.workflow_runs || [];
}
const emoji = (x) => x.status !== "completed" ? "⏳" : x.conclusion === "success" ? "✅" : x.conclusion === "failure" ? "❌" : "◽";
// ¿Es una corrida de recon? (el run-name empieza por "recon"; pentest por "pentest")
function isRecon(x) { return /^recon\b/i.test(x.display_title || ""); }
// Etiqueta de botón: tipo (🔎 recon / 🛡️ pentest) + objetivo + nº de corrida.
function runLabel(x) {
  let t = (x.display_title || "").replace(/^(recon|pentest)\s+/i, "").trim();
  const m = t.match(/https?:\/\/([^/\s]+)/i);
  if (m) t = m[1];
  if (!t || /^\(scope\.txt\)$/i.test(t)) t = "corrida";
  if (t.length > 20) t = t.slice(0, 19) + "…";
  return `${emoji(x)} ${isRecon(x) ? "🔎" : "🛡️"} ${t} · #${x.run_number}`;
}
async function sendStatus(env) {
  const runs = await listRuns(env, 10);
  if (runs === null) return send(env, "📊 No pude leer el estado. Falta permiso 'Actions: Read' en el GH_TOKEN.");
  if (!runs.length) return send(env, "📊 Aún no hay corridas.");
  const running = runs.filter((x) => x.status !== "completed");
  const last = runs.find((x) => x.status === "completed");
  let t = "📊 <b>Estado</b>\n";
  t += running.length ? `⏳ En curso: ${running.length} — ${h(running[0].display_title)}\n` : "✔️ Nada en curso ahora.\n";
  if (last) t += `Última: ${emoji(last)} ${h(last.display_title)}`;
  return send(env, t);
}
async function sendHistory(env) {
  const runs = await listRuns(env, 10);
  if (runs === null) return send(env, "🗂️ No pude leer el historial. Falta permiso 'Actions: Read' en el GH_TOKEN.");
  if (!runs.length) return send(env, "🗂️ Aún no hay historial.");
  const lines = runs.map((x) => `${emoji(x)} ${isRecon(x) ? "🔎" : "🛡️"} ${(x.created_at || "").replace("T", " ").replace("Z", "").slice(0, 16)} — <a href="${x.html_url}">${h(x.display_title)}</a>`);
  // Pentest -> botón 🧩 Hallazgos (acc:). Recon -> botón que abre la corrida (tiene recon.md, no findings).
  const rows = runs.filter((x) => x.status === "completed").slice(0, 8).map((x) =>
    isRecon(x) ? [{ text: runLabel(x), url: x.html_url }] : [{ text: runLabel(x), callback_data: "acc:" + x.id }]);
  rows.push([{ text: "« Menú", callback_data: "menu" }]);
  return send(env, "🗂️ <b>Últimas corridas</b> (🔎 recon · 🛡️ pentest):\n" + lines.join("\n"), { inline_keyboard: rows });
}

function setCommands(env) {
  return api(env, "setMyCommands", { commands: [
    { command: "menu", description: "Menú principal" },
    { command: "nuevo", description: "Nuevo escaneo (elige objetivo)" },
    { command: "objetivos", description: "Ver/añadir/quitar objetivos autorizados" },
    { command: "scan", description: "Lanzar pentest (incluye la URL)" },
    { command: "recon", description: "Reconocer un dominio (subdominios + ranking)" },
    { command: "history", description: "Historial de pentests" },
    { command: "status", description: "¿Hay algo corriendo?" },
    { command: "help", description: "Ayuda / alcance" },
  ] });
}
