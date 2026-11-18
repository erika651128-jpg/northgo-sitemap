const SERVICES = new Set(["貨運物流", "專案物流", "倉儲物流", "船務代理", "其他"]);
const STATUSES = new Set(["new", "processing", "replied", "closed"]);
const SESSION_HOURS = 12;
const PBKDF2_ROUNDS = 100000;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }
    try {
      await ensureAdmin(env);
      return await handleApi(request, env, url);
    } catch (error) {
      return json({ error: "server", detail: error instanceof Error ? error.message : "failed" }, 500);
    }
  },
};

async function handleApi(request, env, url) {
  const path = url.pathname;
  if (request.method === "POST" && path === "/api/inquiries") {
    return createInquiry(request, env, false);
  }
  if (request.method === "POST" && path === "/api/admin/login") return login(request, env);
  if (request.method === "POST" && path === "/api/admin/logout") return logout(request, env);
  if (request.method === "GET" && path === "/api/admin/me") return me(request, env);
  if (request.method === "GET" && path === "/api/admin/inquiries") return listInquiries(request, env, url);
  if (request.method === "POST" && path === "/api/admin/inquiries") return createInquiry(request, env, true);
  const item = path.match(/^\/api\/admin\/inquiries\/(\d+)$/);
  if (item && request.method === "GET") return getInquiry(request, env, item[1]);
  if (item && request.method === "PATCH") return updateInquiry(request, env, item[1]);
  if (item && request.method === "DELETE") return deleteInquiry(request, env, item[1]);
  return json({ error: "not_found" }, 404);
}

async function createInquiry(request, env, asAdmin) {
  if (asAdmin && !(await currentUser(request, env))) return json({ error: "unauthorized" }, 401);
  const payload = await readPayload(request);
  const fields = publicFields(payload);
  if (fields.error) return fail(request, fields.error);
  let status = "new";
  let note = "";
  if (asAdmin) {
    status = clean(payload.status || "new", 20);
    if (!STATUSES.has(status)) return json({ error: "status" }, 400);
    note = clean(payload.admin_note, 4000, true);
  }
  const stamp = new Date().toISOString();
  const result = await env.DB.prepare(
    `INSERT INTO inquiries (
      created_at, updated_at, status, first_name, last_name, company,
      email, phone, country, service, message, admin_note
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(
    stamp, stamp, status, fields.first_name, fields.last_name, fields.company,
    fields.email, fields.phone, fields.country, fields.service, fields.message, note
  ).run();
  const id = result.meta.last_row_id;
  if (!asAdmin && wantsHtml(request)) return redirect(request, "/inquire.html?sent=1");
  if (asAdmin) {
    const saved = await env.DB.prepare("SELECT * FROM inquiries WHERE id = ?").bind(id).first();
    return json(saved, 201);
  }
  return json({ id }, 201);
}

async function login(request, env) {
  const payload = await readPayload(request);
  const username = clean(payload.username, 80);
  const password = payload.password == null ? "" : String(payload.password);
  const user = await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(username).first();
  const salt = user ? fromHex(user.salt) : new Uint8Array(16);
  const hash = await hashPassword(password, salt);
  if (!user || !safeEqual(user.password_hash, hash)) {
    if (wantsHtml(request)) return redirect(request, "/admin/login.html?error=1");
    return json({ error: "invalid" }, 401);
  }
  const token = crypto.randomUUID() + crypto.randomUUID();
  const expires = new Date(Date.now() + SESSION_HOURS * 3600 * 1000).toISOString();
  await env.DB.prepare("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)").bind(token, user.id, expires).run();
  const cookie = sessionCookie(request, token, SESSION_HOURS * 3600);
  if (wantsHtml(request)) return redirect(request, "/admin/", cookie);
  return json({ username: user.username }, 200, cookie);
}

async function logout(request, env) {
  const token = readCookie(request, "session");
  if (token) await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run();
  const cookie = sessionCookie(request, "", 0);
  if (wantsHtml(request)) return redirect(request, "/admin/login.html", cookie);
  return json({ ok: true }, 200, cookie);
}

async function me(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  return json({ username: user.username });
}

async function listInquiries(request, env, url) {
  if (!(await currentUser(request, env))) return json({ error: "unauthorized" }, 401);
  const status = clean(url.searchParams.get("status") || "", 20);
  const term = clean(url.searchParams.get("q") || "", 80).toLowerCase();
  const query = STATUSES.has(status)
    ? env.DB.prepare("SELECT * FROM inquiries WHERE status = ? ORDER BY id DESC").bind(status)
    : env.DB.prepare("SELECT * FROM inquiries ORDER BY id DESC");
  let items = (await query.all()).results;
  if (term) {
    items = items.filter((item) => [item.first_name, item.last_name, item.company, item.email, item.country, item.service, item.message].join(" ").toLowerCase().includes(term));
  }
  return json({ items });
}

async function getInquiry(request, env, id) {
  if (!(await currentUser(request, env))) return json({ error: "unauthorized" }, 401);
  const row = await env.DB.prepare("SELECT * FROM inquiries WHERE id = ?").bind(id).first();
  if (!row) return json({ error: "not_found" }, 404);
  return json(row);
}

async function updateInquiry(request, env, id) {
  if (!(await currentUser(request, env))) return json({ error: "unauthorized" }, 401);
  const current = await env.DB.prepare("SELECT * FROM inquiries WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  const payload = await readPayload(request);
  const merged = { ...current, ...payload };
  const fields = publicFields(merged);
  if (fields.error) return json({ error: fields.error }, 400);
  const status = clean(payload.status ?? current.status, 20);
  if (!STATUSES.has(status)) return json({ error: "status" }, 400);
  const note = clean(payload.admin_note ?? current.admin_note, 4000, true);
  await env.DB.prepare(
    `UPDATE inquiries SET
      updated_at = ?, status = ?, first_name = ?, last_name = ?, company = ?,
      email = ?, phone = ?, country = ?, service = ?, message = ?, admin_note = ?
    WHERE id = ?`
  ).bind(
    new Date().toISOString(), status, fields.first_name, fields.last_name, fields.company,
    fields.email, fields.phone, fields.country, fields.service, fields.message, note, id
  ).run();
  const saved = await env.DB.prepare("SELECT * FROM inquiries WHERE id = ?").bind(id).first();
  return json(saved);
}

async function deleteInquiry(request, env, id) {
  if (!(await currentUser(request, env))) return json({ error: "unauthorized" }, 401);
  const current = await env.DB.prepare("SELECT id FROM inquiries WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  await env.DB.prepare("DELETE FROM inquiries WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

async function ensureAdmin(env) {
  const existing = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind("admin").first();
  if (existing) return;
  const password = env.ADMIN_PASSWORD || "Northgo-admin";
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt);
  try {
    await env.DB.prepare("INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)").bind("admin", hash, toHex(salt)).run();
  } catch (error) {
    if (!String(error).includes("UNIQUE")) throw error;
  }
}

async function currentUser(request, env) {
  const token = readCookie(request, "session");
  if (!token) return null;
  const now = new Date().toISOString();
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now).run();
  return env.DB.prepare(
    `SELECT users.id, users.username
     FROM sessions JOIN users ON users.id = sessions.user_id
     WHERE sessions.token = ?`
  ).bind(token).first();
}

function publicFields(payload) {
  const fields = {
    first_name: clean(payload.first_name, 80),
    last_name: clean(payload.last_name, 80),
    company: clean(payload.company, 120),
    email: clean(payload.email, 160),
    phone: clean(payload.phone, 40),
    country: clean(payload.country, 80),
    service: clean(payload.service, 40),
    message: clean(payload.message, 4000, true),
  };
  if (!fields.first_name || !fields.last_name || !fields.company || !fields.email || !fields.message) return { error: "missing" };
  if (!validEmail(fields.email)) return { error: "email" };
  if (!SERVICES.has(fields.service)) return { error: "service" };
  return fields;
}

function clean(value, limit, multiline = false) {
  let text = value == null ? "" : String(value);
  text = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").trim();
  if (multiline) {
    text = text.split("\n").map((line) => line.replace(/\s+/g, " ").trim()).filter(Boolean).join("\n");
  } else {
    text = text.replace(/\s+/g, " ");
  }
  return text.slice(0, limit);
}

function validEmail(value) {
  if (value.length < 6 || value.length > 160 || value.split("@").length !== 2 || value.includes(" ")) return false;
  const [local, domain] = value.split("@");
  return Boolean(local) && domain.includes(".");
}

function wantsHtml(request) {
  const accept = request.headers.get("Accept") || "";
  const type = request.headers.get("Content-Type") || "";
  return !accept.includes("application/json") && !type.includes("application/json");
}

function fail(request, error) {
  if (wantsHtml(request)) return redirect(request, "/inquire.html?error=" + error);
  return json({ error }, 400);
}

async function readPayload(request) {
  const type = request.headers.get("Content-Type") || "";
  if (type.includes("application/json")) {
    const data = await request.json();
    return data && typeof data === "object" ? data : {};
  }
  const form = await request.formData();
  const payload = {};
  for (const [key, value] of form.entries()) payload[key] = String(value);
  return payload;
}

function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const item = part.trim();
    const index = item.indexOf("=");
    if (index > 0 && item.slice(0, index) === name) return decodeURIComponent(item.slice(index + 1));
  }
  return "";
}

function sessionCookie(request, token, maxAge) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`;
}

function json(payload, status = 200, cookie) {
  const headers = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
  if (cookie) headers["set-cookie"] = cookie;
  return new Response(JSON.stringify(payload), { status, headers });
}

function redirect(request, location, cookie) {
  const headers = { location };
  if (cookie) headers["set-cookie"] = cookie;
  return new Response(null, { status: 303, headers });
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: PBKDF2_ROUNDS, hash: "SHA-256" }, key, 256);
  return toHex(new Uint8Array(bits));
}

function toHex(bytes) {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) bytes[index] = parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  return bytes;
}

function safeEqual(left, right) {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let index = 0; index < left.length; index += 1) diff |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return diff === 0;
}
