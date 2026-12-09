const SERVICE_LABELS = {
  freight: "貨運物流",
  project: "專案物流",
  warehouse: "倉儲物流",
  agency: "船務代理",
  other: "其他",
  "貨運物流": "貨運物流",
  "專案物流": "專案物流",
  "倉儲物流": "倉儲物流",
  "船務代理": "船務代理",
  "其他": "其他",
};
const SERVICES = new Set(Object.keys(SERVICE_LABELS));
const STATUSES = new Set(["new", "processing", "replied"]);
const LIMITING_PERMISSIONS = new Set(["inquiries.own", "inquiries.status_processing"]);
const LANGS = new Set(["zh", "ja", "en"]);
const SECTIONS = new Set(["home", "services", "company", "contact", "legal"]);
const PAGE_STATUSES = new Set(["live", "anchor", "wait", "note"]);
const MENU_KEYS = new Set(["", "dashboard", "inquiries", "users", "roles", "permissions", "menus", "pages"]);
const ACCOUNT_STATUSES = new Set(["active", "disabled"]);
const SESSION_HOURS = 12;
const PBKDF2_ROUNDS = 100000;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }
    try {
      await ensureAdmin(env, request);
      return await handleApi(request, env, url);
    } catch (error) {
      return json({ error: "server", detail: error instanceof Error ? error.message : "failed" }, 500);
    }
  },
};

async function handleApi(request, env, url) {
  const path = url.pathname;
  if (request.method === "GET" && path === "/api/pages") return listPages(env, url, null);
  if (request.method === "POST" && path === "/api/inquiries") {
    return createInquiry(request, env, false);
  }
  if (request.method === "GET" && path === "/api/admin/pages") return listPages(env, url, request);
  if (request.method === "POST" && path === "/api/admin/pages") return createPage(request, env);
  if (request.method === "POST" && path === "/api/admin/login") return login(request, env);
  if (request.method === "POST" && path === "/api/admin/logout") return logout(request, env);
  if (request.method === "GET" && path === "/api/admin/me") return me(request, env);
  if (request.method === "GET" && path === "/api/admin/dashboard") return dashboard(request, env);
  if (request.method === "GET" && path === "/api/admin/users") return listUsers(request, env);
  if (request.method === "POST" && path === "/api/admin/users") return createUser(request, env);
  const account = path.match(/^\/api\/admin\/users\/(\d+)$/);
  if (account && request.method === "PATCH") return updateUser(request, env, account[1]);
  if (account && request.method === "DELETE") return deleteUser(request, env, account[1]);
  if (request.method === "GET" && path === "/api/admin/roles") return listRoles(request, env);
  if (request.method === "POST" && path === "/api/admin/roles") return createRole(request, env);
  const roleItem = path.match(/^\/api\/admin\/roles\/(\d+)$/);
  if (roleItem && request.method === "PATCH") return updateRole(request, env, roleItem[1]);
  if (roleItem && request.method === "DELETE") return deleteRole(request, env, roleItem[1]);
  if (request.method === "GET" && path === "/api/admin/permissions") return listPermissions(request, env);
  if (request.method === "POST" && path === "/api/admin/permissions") return createPermission(request, env);
  const permItem = path.match(/^\/api\/admin\/permissions\/(\d+)$/);
  if (permItem && request.method === "PATCH") return updatePermission(request, env, permItem[1]);
  if (permItem && request.method === "DELETE") return deletePermission(request, env, permItem[1]);
  if (request.method === "GET" && path === "/api/admin/menus") return listMenus(request, env);
  if (request.method === "POST" && path === "/api/admin/menus") return createMenu(request, env);
  const menuItem = path.match(/^\/api\/admin\/menus\/(\d+)$/);
  if (menuItem && request.method === "PATCH") return updateMenu(request, env, menuItem[1]);
  if (menuItem && request.method === "DELETE") return deleteMenu(request, env, menuItem[1]);
  if (request.method === "GET" && path === "/api/admin/inquiries") return listInquiries(request, env, url);
  if (request.method === "POST" && path === "/api/admin/inquiries") return createInquiry(request, env, true);
  const pageItem = path.match(/^\/api\/admin\/pages\/(\d+)$/);
  if (pageItem && request.method === "PATCH") return updatePage(request, env, pageItem[1]);
  if (pageItem && request.method === "DELETE") return deletePage(request, env, pageItem[1]);
  const item = path.match(/^\/api\/admin\/inquiries\/(\d+)$/);
  if (item && request.method === "GET") return getInquiry(request, env, item[1]);
  if (item && request.method === "PATCH") return updateInquiry(request, env, item[1]);
  if (item && request.method === "DELETE") return deleteInquiry(request, env, item[1]);
  return json({ error: "not_found" }, 404);
}

async function createInquiry(request, env, asAdmin) {
  if (asAdmin) {
    const gate = await requirePermission(request, env, "inquiries.write");
    if (gate.error) return gate.error;
  }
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
  const locale = normalizeLang(payload.locale);
  const stamp = new Date().toISOString();
  let assignee = null;
  if (asAdmin) {
    const next = await assigneeValue(env, payload);
    if (next.error) return json({ error: next.error }, 400);
    if (!next.skip) assignee = next.id;
  }
  const result = await env.DB.prepare(
    `INSERT INTO inquiries (
      created_at, updated_at, status, locale, first_name, last_name, company,
      email, phone, country, service, message, admin_note, assignee_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(
    stamp, stamp, status, locale, fields.first_name, fields.last_name, fields.company,
    fields.email, fields.phone, fields.country, fields.service, fields.message, note, assignee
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
  if (user && safeEqual(user.password_hash, hash) && user.status === "disabled") {
    if (wantsHtml(request)) return redirect(request, "/admin/login.html?error=disabled");
    return json({ error: "disabled" }, 403);
  }
  if (!user || !safeEqual(user.password_hash, hash)) {
    if (wantsHtml(request)) return redirect(request, "/admin/login.html?error=1");
    return json({ error: "invalid" }, 401);
  }
  const token = crypto.randomUUID() + crypto.randomUUID();
  const expires = new Date(Date.now() + SESSION_HOURS * 3600 * 1000).toISOString();
  await env.DB.prepare("UPDATE users SET last_login = ? WHERE id = ?").bind(new Date().toISOString(), user.id).run();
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
  return json(await sessionProfile(env, user));
}

function seesOwnInquiries(user) {
  return user.permissions.includes("inquiries.own");
}

function canReadInquiry(user, row) {
  if (!user.permissions.includes("inquiries.read")) return false;
  if (seesOwnInquiries(user) && Number(row.assignee_id) !== Number(user.id)) return false;
  return true;
}

const INQUIRY_SELECT = `SELECT inquiries.*, users.display_name AS assignee_name, users.username AS assignee_username
  FROM inquiries LEFT JOIN users ON users.id = inquiries.assignee_id`;

async function listInquiries(request, env, url) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  if (!user.permissions.includes("inquiries.read")) return json({ error: "forbidden" }, 403);
  const status = clean(url.searchParams.get("status") || "", 20);
  const term = clean(url.searchParams.get("q") || "", 80).toLowerCase();
  const where = [];
  const binds = [];
  if (seesOwnInquiries(user)) {
    where.push("inquiries.assignee_id = ?");
    binds.push(user.id);
  }
  if (STATUSES.has(status) || status === "closed") {
    where.push("inquiries.status = ?");
    binds.push(status);
  }
  const sql = INQUIRY_SELECT + (where.length ? " WHERE " + where.join(" AND ") : "") + " ORDER BY inquiries.id DESC";
  const statement = binds.length ? env.DB.prepare(sql).bind(...binds) : env.DB.prepare(sql);
  let items = (await statement.all()).results;
  if (term) {
    items = items.filter((item) => [item.first_name, item.last_name, item.company, item.email, item.country, item.service, item.message].join(" ").toLowerCase().includes(term));
  }
  let assignees = [];
  if (user.permissions.includes("inquiries.assign") || user.permissions.includes("inquiries.write")) {
    assignees = (await env.DB.prepare(
      `SELECT users.id, users.username, users.display_name, roles.name AS role_name
       FROM users LEFT JOIN roles ON roles.id = users.role_id
       WHERE users.status != 'disabled' ORDER BY users.id`
    ).all()).results;
  }
  return json({ items, assignees });
}

async function getInquiry(request, env, id) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  if (!user.permissions.includes("inquiries.read")) return json({ error: "forbidden" }, 403);
  const row = await env.DB.prepare(INQUIRY_SELECT + " WHERE inquiries.id = ?").bind(id).first();
  if (!row || !canReadInquiry(user, row)) return json({ error: "not_found" }, 404);
  return json(row);
}

async function assigneeValue(env, payload) {
  if (!Object.prototype.hasOwnProperty.call(payload, "assignee_id")) return { skip: true };
  if (payload.assignee_id === "" || payload.assignee_id == null) return { id: null };
  const id = Number(payload.assignee_id);
  if (!Number.isInteger(id) || id <= 0) return { error: "assignee" };
  const exists = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND status != 'disabled'").bind(id).first();
  if (!exists) return { error: "assignee" };
  return { id };
}

async function updateInquiry(request, env, id) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  const canWrite = user.permissions.includes("inquiries.write");
  const canUpdate = canWrite || user.permissions.includes("inquiries.update");
  const canAssign = canWrite || user.permissions.includes("inquiries.assign");
  if (!canUpdate && !canAssign) return json({ error: "forbidden" }, 403);
  const current = await env.DB.prepare("SELECT * FROM inquiries WHERE id = ?").bind(id).first();
  if (!current || !canReadInquiry(user, current)) return json({ error: "not_found" }, 404);
  const payload = await readPayload(request);
  let fields = current;
  if (canWrite) {
    const merged = { ...current, ...payload };
    fields = publicFields(merged);
    if (fields.error) return json({ error: fields.error }, 400);
  }
  let status = current.status;
  let note = current.admin_note || "";
  if (canUpdate) {
    status = clean(payload.status ?? current.status, 20);
    const keepClosed = status === "closed" && current.status === "closed";
    if (!keepClosed && !STATUSES.has(status)) return json({ error: "status" }, 400);
    if (user.permissions.includes("inquiries.status_processing") && status !== current.status && status !== "processing") {
      return json({ error: "status_limited" }, 400);
    }
    note = clean(payload.admin_note ?? current.admin_note, 4000, true);
  }
  let assignee = current.assignee_id || null;
  if (canAssign) {
    const next = await assigneeValue(env, payload);
    if (next.error) return json({ error: next.error }, 400);
    if (!next.skip) assignee = next.id;
  }
  await env.DB.prepare(
    `UPDATE inquiries SET
      updated_at = ?, status = ?, first_name = ?, last_name = ?, company = ?,
      email = ?, phone = ?, country = ?, service = ?, message = ?, admin_note = ?, assignee_id = ?
    WHERE id = ?`
  ).bind(
    new Date().toISOString(), status, fields.first_name, fields.last_name, fields.company,
    fields.email, fields.phone, fields.country, fields.service, fields.message, note, assignee, id
  ).run();
  const saved = await env.DB.prepare(INQUIRY_SELECT + " WHERE inquiries.id = ?").bind(id).first();
  return json(saved);
}

async function deleteInquiry(request, env, id) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  if (!user.permissions.includes("inquiries.delete")) return json({ error: "forbidden" }, 403);
  const current = await env.DB.prepare("SELECT * FROM inquiries WHERE id = ?").bind(id).first();
  if (!current || !canReadInquiry(user, current)) return json({ error: "not_found" }, 404);
  await env.DB.prepare("DELETE FROM inquiries WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

let schemaReady = false;

async function ensureAdmin(env, request) {
  if (!schemaReady) {
    try {
      await env.DB.prepare("ALTER TABLE users ADD COLUMN created_at TEXT NOT NULL DEFAULT ''").run();
    } catch (error) {
      if (!String(error).toLowerCase().includes("duplicate column")) throw error;
    }
    try {
      await env.DB.prepare("ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''").run();
    } catch (error) {
      if (!String(error).toLowerCase().includes("duplicate column")) throw error;
    }
    try {
      await env.DB.prepare("ALTER TABLE inquiries ADD COLUMN locale TEXT NOT NULL DEFAULT 'zh'").run();
    } catch (error) {
      if (!String(error).toLowerCase().includes("duplicate column")) throw error;
    }
    try {
      await env.DB.prepare("ALTER TABLE users ADD COLUMN role_id INTEGER").run();
    } catch (error) {
      if (!String(error).toLowerCase().includes("duplicate column")) throw error;
    }
    try {
      await env.DB.prepare("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'").run();
    } catch (error) {
      if (!String(error).toLowerCase().includes("duplicate column")) throw error;
    }
    try {
      await env.DB.prepare("ALTER TABLE users ADD COLUMN last_login TEXT").run();
    } catch (error) {
      if (!String(error).toLowerCase().includes("duplicate column")) throw error;
    }
    try {
      await env.DB.prepare("ALTER TABLE inquiries ADD COLUMN assignee_id INTEGER").run();
    } catch (error) {
      if (!String(error).toLowerCase().includes("duplicate column")) throw error;
    }
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS roles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        is_system INTEGER NOT NULL DEFAULT 0
      )`
    ).run();
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS permissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        group_name TEXT NOT NULL DEFAULT '',
        is_system INTEGER NOT NULL DEFAULT 0
      )`
    ).run();
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS role_permissions (
        role_id INTEGER NOT NULL,
        permission_id INTEGER NOT NULL,
        PRIMARY KEY (role_id, permission_id)
      )`
    ).run();
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS menus (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        parent_id INTEGER,
        label TEXT NOT NULL,
        menu_key TEXT NOT NULL DEFAULT '',
        permission_code TEXT NOT NULL DEFAULT '',
        sort_order INTEGER NOT NULL DEFAULT 0,
        visible INTEGER NOT NULL DEFAULT 1,
        is_system INTEGER NOT NULL DEFAULT 0
      )`
    ).run();
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        lang TEXT NOT NULL,
        section TEXT NOT NULL,
        slug TEXT NOT NULL,
        title TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '',
        path TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'live',
        points TEXT NOT NULL DEFAULT '',
        sort_order INTEGER NOT NULL DEFAULT 0,
        UNIQUE(lang, slug)
      )`
    ).run();
    await env.DB.prepare("UPDATE users SET created_at = ? WHERE created_at IS NULL OR created_at = ''").bind(new Date().toISOString()).run();
    await env.DB.prepare("UPDATE users SET status = 'active' WHERE status IS NULL OR status = ''").run();
    await seedPages(env, request);
    await seedRbac(env);
    schemaReady = true;
  }
  const existing = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind("admin").first();
  if (existing) return;
  const password = env.ADMIN_PASSWORD || "Northgo-admin";
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt);
  try {
    await env.DB.prepare("INSERT INTO users (username, password_hash, salt, created_at, status) VALUES (?, ?, ?, ?, 'active')").bind("admin", hash, toHex(salt), new Date().toISOString()).run();
    await seedRbac(env);
  } catch (error) {
    if (!String(error).includes("UNIQUE")) throw error;
  }
}

function publicUser(row) {
  return {
    id: row.id,
    username: row.username,
    display_name: row.display_name || "",
    created_at: row.created_at || "",
    last_login: row.last_login || "",
    status: row.status || "active",
    role_id: row.role_id || null,
    role_code: row.role_code || "",
    role_name: row.role_name || "",
  };
}

const USER_SELECT = `SELECT users.id, users.username, users.display_name, users.created_at, users.last_login, users.status, users.role_id,
  roles.code AS role_code, roles.name AS role_name
  FROM users LEFT JOIN roles ON roles.id = users.role_id`;

function validUsername(value) {
  return /^[A-Za-z0-9._-]{3,40}$/.test(value);
}

async function listUsers(request, env) {
  const gate = await requirePermission(request, env, "users.read");
  if (gate.error) return gate.error;
  const items = (await env.DB.prepare(USER_SELECT + " ORDER BY users.id ASC").all()).results;
  return json({ items: items.map(publicUser), current_id: gate.user.id });
}

async function createUser(request, env) {
  const gate = await requirePermission(request, env, "users.write");
  if (gate.error) return gate.error;
  const payload = await readPayload(request);
  const username = clean(payload.username, 40);
  const displayName = clean(payload.display_name, 40);
  const password = payload.password == null ? "" : String(payload.password);
  const status = clean(payload.status || "active", 20);
  const role = await env.DB.prepare("SELECT id FROM roles WHERE id = ?").bind(Number(payload.role_id)).first();
  if (!validUsername(username)) return json({ error: "username" }, 400);
  if (password.length < 8) return json({ error: "password" }, 400);
  if (!ACCOUNT_STATUSES.has(status) || !role) return json({ error: "invalid" }, 400);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt);
  try {
    const result = await env.DB.prepare(
      "INSERT INTO users (username, password_hash, salt, display_name, created_at, status, role_id) VALUES (?, ?, ?, ?, ?, ?, ?)"
    ).bind(username, hash, toHex(salt), displayName, new Date().toISOString(), status, role.id).run();
    const saved = await env.DB.prepare(USER_SELECT + " WHERE users.id = ?").bind(result.meta.last_row_id).first();
    return json(publicUser(saved), 201);
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "taken" }, 409);
    throw error;
  }
}

async function updateUser(request, env, id) {
  const gate = await requirePermission(request, env, "users.write");
  if (gate.error) return gate.error;
  const current = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  const payload = await readPayload(request);
  const username = clean(payload.username ?? current.username, 40);
  const displayName = clean(payload.display_name ?? current.display_name, 40);
  const password = payload.password == null ? "" : String(payload.password);
  const status = clean(payload.status ?? current.status ?? "active", 20);
  const roleId = Number(payload.role_id ?? current.role_id);
  const role = await env.DB.prepare("SELECT id, code FROM roles WHERE id = ?").bind(roleId).first();
  if (!validUsername(username)) return json({ error: "username" }, 400);
  if (password && password.length < 8) return json({ error: "password" }, 400);
  if (!ACCOUNT_STATUSES.has(status) || !role) return json({ error: "invalid" }, 400);
  if (String(gate.user.id) === String(id) && status === "disabled") return json({ error: "self" }, 400);
  if (await losesLastAdmin(env, current, role.code, status)) return json({ error: "last_admin" }, 400);
  const salt = password ? crypto.getRandomValues(new Uint8Array(16)) : null;
  const hash = password ? await hashPassword(password, salt) : current.password_hash;
  try {
    await env.DB.prepare(
      "UPDATE users SET username = ?, display_name = ?, password_hash = ?, salt = ?, status = ?, role_id = ? WHERE id = ?"
    ).bind(username, displayName, hash, password ? toHex(salt) : current.salt, status, role.id, id).run();
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "taken" }, 409);
    throw error;
  }
  if (password || status === "disabled") await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id).run();
  const saved = await env.DB.prepare(USER_SELECT + " WHERE users.id = ?").bind(id).first();
  return json(publicUser(saved));
}

async function deleteUser(request, env, id) {
  const gate = await requirePermission(request, env, "users.write");
  if (gate.error) return gate.error;
  if (String(gate.user.id) === String(id)) return json({ error: "self" }, 400);
  const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM users").first();
  if (count.total <= 1) return json({ error: "last" }, 400);
  const current = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  if (await losesLastAdmin(env, current, "", "disabled")) return json({ error: "last_admin" }, 400);
  await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

async function currentUser(request, env) {
  const token = readCookie(request, "session");
  if (!token) return null;
  const now = new Date().toISOString();
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now).run();
  const user = await env.DB.prepare(
    `SELECT users.id, users.username, users.display_name, users.role_id, users.status,
            roles.code AS role_code, roles.name AS role_name
     FROM sessions JOIN users ON users.id = sessions.user_id
     LEFT JOIN roles ON roles.id = users.role_id
     WHERE sessions.token = ?`
  ).bind(token).first();
  if (!user || user.status === "disabled") return null;
  const rows = user.role_id
    ? (await env.DB.prepare(
      `SELECT permissions.code FROM role_permissions
       JOIN permissions ON permissions.id = role_permissions.permission_id
       WHERE role_permissions.role_id = ?`
    ).bind(user.role_id).all()).results
    : [];
  user.permissions = rows.map((row) => row.code);
  return user;
}

async function requirePermission(request, env, code) {
  const user = await currentUser(request, env);
  if (!user) return { error: json({ error: "unauthorized" }, 401) };
  if (!user.permissions.includes(code)) return { error: json({ error: "forbidden" }, 403) };
  return { user };
}

async function sessionProfile(env, user) {
  const menus = (await env.DB.prepare(
    "SELECT id, parent_id, label, menu_key, permission_code, sort_order FROM menus WHERE visible = 1 ORDER BY sort_order ASC, id ASC"
  ).all()).results.filter((row) => !row.permission_code || user.permissions.includes(row.permission_code));
  return {
    id: user.id,
    username: user.username,
    display_name: user.display_name || "",
    status: user.status || "active",
    role: user.role_id ? { id: user.role_id, code: user.role_code, name: user.role_name } : null,
    permissions: user.permissions,
    menus,
  };
}

async function losesLastAdmin(env, current, nextRoleCode, nextStatus) {
  const admin = await env.DB.prepare("SELECT id FROM roles WHERE code = 'admin'").first();
  if (!admin || Number(current.role_id) !== Number(admin.id) || current.status === "disabled") return false;
  const stays = nextRoleCode === "admin" && nextStatus === "active";
  if (stays) return false;
  const others = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM users WHERE role_id = ? AND status != 'disabled' AND id != ?"
  ).bind(admin.id, current.id).first();
  return others.total < 1;
}

const PERMISSION_SEED = [
  ["dashboard.view", "查看儀表板", "儀表板"],
  ["inquiries.read", "查看詢問", "詢問案件"],
  ["inquiries.own", "只看指派給自己的詢問", "詢問案件"],
  ["inquiries.update", "改狀態和備註", "詢問案件"],
  ["inquiries.status_processing", "狀態只能改成處理中", "詢問案件"],
  ["inquiries.assign", "指派詢問負責人", "詢問案件"],
  ["inquiries.delete", "刪除詢問", "詢問案件"],
  ["inquiries.write", "新增與修改詢問內容", "詢問案件"],
  ["users.read", "查看使用者", "使用者"],
  ["users.write", "管理使用者", "使用者"],
  ["roles.read", "查看角色", "角色"],
  ["roles.write", "管理角色", "角色"],
  ["permissions.read", "查看權限", "權限"],
  ["permissions.write", "管理權限", "權限"],
  ["menus.read", "查看選單", "選單"],
  ["menus.write", "管理選單", "選單"],
  ["pages.read", "查看前台頁面", "前台頁面"],
  ["pages.write", "管理前台頁面", "前台頁面"],
];

const MENU_SEED = [
  ["儀表板", "dashboard", "dashboard.view", 10],
  ["詢問案件", "inquiries", "inquiries.read", 20],
  ["使用者", "users", "users.read", 30],
  ["角色", "roles", "roles.read", 40],
  ["權限", "permissions", "permissions.read", 50],
  ["前台頁面", "pages", "pages.read", 70],
  ["系統設定", "", "", 80],
  ["選單管理", "menus", "menus.read", 10],
];

async function seedRbac(env) {
  for (const [code, name, groupName] of PERMISSION_SEED) {
    await env.DB.prepare(
      "INSERT INTO permissions (code, name, group_name, is_system) VALUES (?, ?, ?, 1) ON CONFLICT(code) DO NOTHING"
    ).bind(code, name, groupName).run();
  }
  const roleSeed = [
    ["admin", "管理員", "可看全部詢問、修改狀態與備註、刪除詢問，並管理帳號和角色。"],
    ["sales", "業務", "可看全部詢問，並修改狀態與備註。不能刪除，也不能管理帳號。"],
    ["support", "客服", "只能看指派給自己的詢問，狀態只能改成處理中。不能刪除，也不能管理帳號。"],
    ["editor", "內容編輯", "可處理詢問案件與前台頁面。"],
    ["viewer", "唯讀人員", "只能查看詢問案件與前台頁面。"],
  ];
  for (const [code, name, description] of roleSeed) {
    await env.DB.prepare(
      "INSERT INTO roles (code, name, description, is_system) VALUES (?, ?, ?, 1) ON CONFLICT(code) DO UPDATE SET name = excluded.name, description = excluded.description"
    ).bind(code, name, description).run();
  }
  const permissions = (await env.DB.prepare("SELECT id, code FROM permissions").all()).results;
  const byCode = Object.fromEntries(permissions.map((row) => [row.code, row.id]));
  const roles = (await env.DB.prepare("SELECT id, code FROM roles WHERE is_system = 1").all()).results;
  const grants = {
    admin: permissions.filter((row) => PERMISSION_SEED.some((item) => item[0] === row.code) && !LIMITING_PERMISSIONS.has(row.code)).map((row) => row.id),
    sales: ["dashboard.view", "inquiries.read", "inquiries.update", "inquiries.assign"].map((code) => byCode[code]).filter(Boolean),
    support: ["dashboard.view", "inquiries.read", "inquiries.own", "inquiries.update", "inquiries.status_processing"].map((code) => byCode[code]).filter(Boolean),
    editor: ["dashboard.view", "inquiries.read", "inquiries.write", "inquiries.update", "pages.read", "pages.write"].map((code) => byCode[code]).filter(Boolean),
    viewer: ["dashboard.view", "inquiries.read", "pages.read"].map((code) => byCode[code]).filter(Boolean),
  };
  for (const role of roles) {
    const linked = await env.DB.prepare("SELECT COUNT(*) AS total FROM role_permissions WHERE role_id = ?").bind(role.id).first();
    if (role.code === "admin") {
      const statements = grants.admin.map((permissionId) => env.DB.prepare(
        "INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?) ON CONFLICT(role_id, permission_id) DO NOTHING"
      ).bind(role.id, permissionId));
      if (statements.length) await env.DB.batch(statements);
    } else if (!linked.total && grants[role.code]) {
      await env.DB.batch(grants[role.code].map((permissionId) => env.DB.prepare(
        "INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)"
      ).bind(role.id, permissionId)));
    }
  }
  const adminRole = roles.find((role) => role.code === "admin") || await env.DB.prepare("SELECT id, code FROM roles WHERE code = 'admin'").first();
  if (adminRole) {
    await env.DB.prepare("UPDATE users SET role_id = ? WHERE role_id IS NULL").bind(adminRole.id).run();
  }
  const menuCount = await env.DB.prepare("SELECT COUNT(*) AS total FROM menus").first();
  if (!menuCount.total) {
    await env.DB.batch(MENU_SEED.filter((item) => item[1] !== "menus").map(([label, menuKey, permissionCode, sortOrder]) => env.DB.prepare(
      "INSERT INTO menus (label, menu_key, permission_code, sort_order, visible, is_system) VALUES (?, ?, ?, ?, 1, 1)"
    ).bind(label, menuKey, permissionCode, sortOrder)));
  }
  await ensureSettingsMenu(env);
}

async function ensureSettingsMenu(env) {
  let folder = await env.DB.prepare("SELECT id FROM menus WHERE menu_key = '' AND label = '系統設定'").first();
  if (!folder) {
    const created = await env.DB.prepare(
      "INSERT INTO menus (label, menu_key, permission_code, sort_order, visible, is_system) VALUES ('系統設定', '', '', 80, 1, 1)"
    ).run();
    folder = { id: created.meta.last_row_id };
  }
  const menuAdmin = await env.DB.prepare("SELECT id FROM menus WHERE menu_key = 'menus'").first();
  if (!menuAdmin) {
    await env.DB.prepare(
      "INSERT INTO menus (parent_id, label, menu_key, permission_code, sort_order, visible, is_system) VALUES (?, '選單管理', 'menus', 'menus.read', 10, 1, 1)"
    ).bind(folder.id).run();
    return;
  }
  await env.DB.prepare("UPDATE menus SET parent_id = ? WHERE menu_key = 'menus' AND (parent_id IS NULL OR parent_id = 0)").bind(folder.id).run();
}

async function dashboard(request, env) {
  const gate = await requirePermission(request, env, "dashboard.view");
  if (gate.error) return gate.error;
  const own = seesOwnInquiries(gate.user);
  const inquiries = own
    ? await env.DB.prepare("SELECT COUNT(*) AS total FROM inquiries WHERE assignee_id = ?").bind(gate.user.id).first()
    : await env.DB.prepare("SELECT COUNT(*) AS total FROM inquiries").first();
  const users = await env.DB.prepare("SELECT COUNT(*) AS total FROM users").first();
  const roles = await env.DB.prepare("SELECT COUNT(*) AS total FROM roles").first();
  const pages = await env.DB.prepare("SELECT COUNT(*) AS total FROM pages").first();
  const recent = gate.user.permissions.includes("inquiries.read")
    ? (own
      ? await env.DB.prepare("SELECT id, created_at, first_name, last_name, company, status FROM inquiries WHERE assignee_id = ? ORDER BY id DESC LIMIT 5").bind(gate.user.id).all()
      : await env.DB.prepare("SELECT id, created_at, first_name, last_name, company, status FROM inquiries ORDER BY id DESC LIMIT 5").all()
    ).results
    : [];
  return json({
    inquiries: inquiries.total,
    users: users.total,
    roles: roles.total,
    pages: pages.total,
    recent,
  });
}

async function listRoles(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  const manage = user.permissions.includes("roles.read");
  if (!manage && !user.permissions.includes("users.read") && !user.permissions.includes("users.write")) {
    return json({ error: "forbidden" }, 403);
  }
  const roles = (await env.DB.prepare("SELECT * FROM roles ORDER BY is_system DESC, id ASC").all()).results;
  const links = (await env.DB.prepare("SELECT role_id, permission_id FROM role_permissions").all()).results;
  const counts = (await env.DB.prepare("SELECT role_id, COUNT(*) AS total FROM users GROUP BY role_id").all()).results;
  const items = roles.map((role) => ({
    id: role.id,
    code: role.code,
    name: role.name,
    description: role.description,
    is_system: role.is_system,
    user_count: counts.find((row) => row.role_id === role.id)?.total || 0,
    permission_ids: manage ? links.filter((row) => row.role_id === role.id).map((row) => row.permission_id) : undefined,
  }));
  return json({ items });
}

async function createRole(request, env) {
  const gate = await requirePermission(request, env, "roles.write");
  if (gate.error) return gate.error;
  const fields = await roleFields(env, await readPayload(request));
  if (fields.error) return json({ error: fields.error }, 400);
  try {
    const result = await env.DB.prepare(
      "INSERT INTO roles (code, name, description, is_system) VALUES (?, ?, ?, 0)"
    ).bind(fields.code, fields.name, fields.description).run();
    await replaceRolePermissions(env, result.meta.last_row_id, fields.permission_ids);
    return json(await roleDetail(env, result.meta.last_row_id), 201);
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "taken" }, 409);
    throw error;
  }
}

async function updateRole(request, env, id) {
  const gate = await requirePermission(request, env, "roles.write");
  if (gate.error) return gate.error;
  const current = await env.DB.prepare("SELECT * FROM roles WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  const fields = await roleFields(env, await readPayload(request), current);
  if (fields.error) return json({ error: fields.error }, 400);
  if (current.code === "admin") {
    const required = (await env.DB.prepare(
      "SELECT id FROM permissions WHERE code IN ('users.write', 'roles.write', 'menus.write')"
    ).all()).results.map((row) => row.id);
    if (required.some((permissionId) => !fields.permission_ids.includes(permissionId))) return json({ error: "admin_lock" }, 400);
  }
  try {
    await env.DB.prepare("UPDATE roles SET code = ?, name = ?, description = ? WHERE id = ?").bind(fields.code, fields.name, fields.description, id).run();
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "taken" }, 409);
    throw error;
  }
  await replaceRolePermissions(env, id, fields.permission_ids);
  return json(await roleDetail(env, id));
}

async function deleteRole(request, env, id) {
  const gate = await requirePermission(request, env, "roles.write");
  if (gate.error) return gate.error;
  const current = await env.DB.prepare("SELECT * FROM roles WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  if (current.is_system) return json({ error: "system" }, 400);
  const used = await env.DB.prepare("SELECT COUNT(*) AS total FROM users WHERE role_id = ?").bind(id).first();
  if (used.total) return json({ error: "in_use" }, 400);
  await env.DB.prepare("DELETE FROM role_permissions WHERE role_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM roles WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

async function roleFields(env, payload, current = {}) {
  const code = clean(payload.code ?? current.code, 32).toLowerCase();
  const name = clean(payload.name ?? current.name, 40);
  const description = clean(payload.description ?? current.description, 200);
  const permissionIds = idList(payload.permission_ids ?? []);
  if (!/^[a-z][a-z0-9_]{1,31}$/.test(code) || !name) return { error: "invalid" };
  if (current.is_system && code !== current.code) return { error: "system" };
  if (permissionIds.length) {
    const found = await env.DB.prepare(
      `SELECT id FROM permissions WHERE id IN (${permissionIds.map(() => "?").join(",")})`
    ).bind(...permissionIds).all();
    if (found.results.length !== permissionIds.length) return { error: "invalid" };
  }
  return { code, name, description, permission_ids: permissionIds };
}

async function replaceRolePermissions(env, roleId, permissionIds) {
  await env.DB.prepare("DELETE FROM role_permissions WHERE role_id = ?").bind(roleId).run();
  if (!permissionIds.length) return;
  await env.DB.batch(permissionIds.map((permissionId) => env.DB.prepare(
    "INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)"
  ).bind(roleId, permissionId)));
}

async function roleDetail(env, id) {
  const role = await env.DB.prepare("SELECT * FROM roles WHERE id = ?").bind(id).first();
  const links = (await env.DB.prepare("SELECT permission_id FROM role_permissions WHERE role_id = ?").bind(id).all()).results;
  const users = await env.DB.prepare("SELECT COUNT(*) AS total FROM users WHERE role_id = ?").bind(id).first();
  return {
    id: role.id,
    code: role.code,
    name: role.name,
    description: role.description,
    is_system: role.is_system,
    user_count: users.total,
    permission_ids: links.map((row) => row.permission_id),
  };
}

async function listPermissions(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  if (!["permissions.read", "roles.read", "roles.write", "menus.read", "menus.write"].some((code) => user.permissions.includes(code))) {
    return json({ error: "forbidden" }, 403);
  }
  const items = (await env.DB.prepare("SELECT * FROM permissions ORDER BY group_name ASC, id ASC").all()).results;
  return json({ items });
}

async function createPermission(request, env) {
  const gate = await requirePermission(request, env, "permissions.write");
  if (gate.error) return gate.error;
  const fields = permissionFields(await readPayload(request));
  if (fields.error) return json({ error: fields.error }, 400);
  try {
    const result = await env.DB.prepare(
      "INSERT INTO permissions (code, name, group_name, is_system) VALUES (?, ?, ?, 0)"
    ).bind(fields.code, fields.name, fields.group_name).run();
    return json(await env.DB.prepare("SELECT * FROM permissions WHERE id = ?").bind(result.meta.last_row_id).first(), 201);
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "taken" }, 409);
    throw error;
  }
}

async function updatePermission(request, env, id) {
  const gate = await requirePermission(request, env, "permissions.write");
  if (gate.error) return gate.error;
  const current = await env.DB.prepare("SELECT * FROM permissions WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  const fields = permissionFields(await readPayload(request), current);
  if (fields.error) return json({ error: fields.error }, 400);
  try {
    await env.DB.prepare("UPDATE permissions SET code = ?, name = ?, group_name = ? WHERE id = ?").bind(fields.code, fields.name, fields.group_name, id).run();
    if (fields.code !== current.code) {
      await env.DB.prepare("UPDATE menus SET permission_code = ? WHERE permission_code = ?").bind(fields.code, current.code).run();
    }
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "taken" }, 409);
    throw error;
  }
  return json(await env.DB.prepare("SELECT * FROM permissions WHERE id = ?").bind(id).first());
}

async function deletePermission(request, env, id) {
  const gate = await requirePermission(request, env, "permissions.write");
  if (gate.error) return gate.error;
  const current = await env.DB.prepare("SELECT * FROM permissions WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  if (current.is_system) return json({ error: "system" }, 400);
  const used = await env.DB.prepare("SELECT COUNT(*) AS total FROM role_permissions WHERE permission_id = ?").bind(id).first();
  const menus = await env.DB.prepare("SELECT COUNT(*) AS total FROM menus WHERE permission_code = ?").bind(current.code).first();
  if (used.total || menus.total) return json({ error: "in_use" }, 400);
  await env.DB.prepare("DELETE FROM permissions WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

function permissionFields(payload, current = {}) {
  const code = clean(payload.code ?? current.code, 48).toLowerCase();
  const name = clean(payload.name ?? current.name, 40);
  const groupName = clean(payload.group_name ?? current.group_name, 40);
  if (!/^[a-z][a-z0-9_.]{1,47}$/.test(code) || !name) return { error: "invalid" };
  if (current.is_system && code !== current.code) return { error: "system" };
  return { code, name, group_name: groupName };
}

async function listMenus(request, env) {
  const gate = await requirePermission(request, env, "menus.read");
  if (gate.error) return gate.error;
  const items = (await env.DB.prepare("SELECT * FROM menus ORDER BY sort_order ASC, id ASC").all()).results;
  return json({ items });
}

async function createMenu(request, env) {
  const gate = await requirePermission(request, env, "menus.write");
  if (gate.error) return gate.error;
  const fields = await menuFields(env, await readPayload(request));
  if (fields.error) return json({ error: fields.error }, 400);
  const result = await env.DB.prepare(
    "INSERT INTO menus (parent_id, label, menu_key, permission_code, sort_order, visible, is_system) VALUES (?, ?, ?, ?, ?, ?, 0)"
  ).bind(fields.parent_id, fields.label, fields.menu_key, fields.permission_code, fields.sort_order, fields.visible).run();
  return json(await env.DB.prepare("SELECT * FROM menus WHERE id = ?").bind(result.meta.last_row_id).first(), 201);
}

async function updateMenu(request, env, id) {
  const gate = await requirePermission(request, env, "menus.write");
  if (gate.error) return gate.error;
  const current = await env.DB.prepare("SELECT * FROM menus WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  const fields = await menuFields(env, await readPayload(request), current);
  if (fields.error) return json({ error: fields.error }, 400);
  await env.DB.prepare(
    "UPDATE menus SET parent_id = ?, label = ?, menu_key = ?, permission_code = ?, sort_order = ?, visible = ? WHERE id = ?"
  ).bind(fields.parent_id, fields.label, fields.menu_key, fields.permission_code, fields.sort_order, fields.visible, id).run();
  return json(await env.DB.prepare("SELECT * FROM menus WHERE id = ?").bind(id).first());
}

async function deleteMenu(request, env, id) {
  const gate = await requirePermission(request, env, "menus.write");
  if (gate.error) return gate.error;
  const current = await env.DB.prepare("SELECT * FROM menus WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  if (current.is_system) return json({ error: "system" }, 400);
  const children = await env.DB.prepare("SELECT COUNT(*) AS total FROM menus WHERE parent_id = ?").bind(id).first();
  if (children.total) return json({ error: "in_use" }, 400);
  await env.DB.prepare("DELETE FROM menus WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

async function menuFields(env, payload, current = {}) {
  const label = clean(payload.label ?? current.label, 40);
  const menuKey = clean(payload.menu_key ?? current.menu_key, 32);
  const permissionCode = clean(payload.permission_code ?? current.permission_code, 48);
  const parentRaw = payload.parent_id ?? current.parent_id;
  const parentId = parentRaw === "" || parentRaw == null ? null : Number(parentRaw);
  const sort = Number(payload.sort_order ?? current.sort_order ?? 0);
  const visible = payload.visible == null ? (current.visible ?? 1) : (payload.visible === true || payload.visible === 1 || payload.visible === "1" ? 1 : 0);
  if (!label || !MENU_KEYS.has(menuKey) || !Number.isFinite(sort)) return { error: "invalid" };
  if (permissionCode) {
    const permission = await env.DB.prepare("SELECT id FROM permissions WHERE code = ?").bind(permissionCode).first();
    if (!permission) return { error: "invalid" };
  }
  if (parentId != null) {
    if (!Number.isInteger(parentId) || (current.id && parentId === Number(current.id))) return { error: "invalid" };
    const parent = await env.DB.prepare("SELECT id, parent_id FROM menus WHERE id = ?").bind(parentId).first();
    if (!parent || parent.parent_id) return { error: "invalid" };
    if (current.id) {
      const child = await env.DB.prepare("SELECT id FROM menus WHERE parent_id = ?").bind(current.id).first();
      if (child) return { error: "invalid" };
    }
  }
  return {
    label,
    menu_key: menuKey,
    permission_code: permissionCode,
    parent_id: parentId,
    sort_order: Math.max(0, Math.min(9999, Math.round(sort))),
    visible,
  };
}

function idList(value) {
  const source = Array.isArray(value) ? value : String(value || "").split(",");
  const ids = [];
  for (const item of source) {
    const id = Number(item);
    if (Number.isInteger(id) && id > 0 && !ids.includes(id)) ids.push(id);
  }
  return ids;
}

function publicFields(payload) {
  const fields = {
    first_name: clean(payload.first_name, 80),
    last_name: clean(payload.last_name, 80),
    company: clean(payload.company, 120),
    email: clean(payload.email, 160),
    phone: clean(payload.phone, 40),
    country: clean(payload.country, 80),
    service: SERVICE_LABELS[clean(payload.service, 40)] || "",
    message: clean(payload.message, 4000, true),
  };
  if (!fields.first_name || !fields.last_name || !fields.company || !fields.email || !fields.message) return { error: "missing" };
  if (!validEmail(fields.email)) return { error: "email" };
  if (!fields.service) return { error: "service" };
  return fields;
}

function normalizeLang(value) {
  const lang = clean(value, 8);
  return LANGS.has(lang) ? lang : "zh";
}

async function seedPages(env, request) {
  const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM pages").first();
  if (count.total) return;
  const origin = new URL(request.url).origin;
  const response = await env.ASSETS.fetch(new Request(origin + "/content/pages.json"));
  if (!response.ok) throw new Error("pages seed missing");
  const seed = await response.json();
  const statements = [];
  for (const item of seed) {
    for (const lang of ["zh", "ja", "en"]) {
      const copy = item[lang];
      if (!copy) continue;
      statements.push(env.DB.prepare(
        `INSERT INTO pages (lang, section, slug, title, summary, path, status, points, sort_order)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(lang, item.section, item.slug, copy.title, copy.summary || "", item.path || "", item.status || "live", copy.points || "", item.sort || 0));
    }
  }
  if (statements.length) await env.DB.batch(statements);
}

function pageFields(payload, current = {}) {
  const lang = normalizeLang(payload.lang ?? current.lang);
  const section = clean(payload.section ?? current.section, 20);
  const slug = clean(payload.slug ?? current.slug, 40).toLowerCase();
  const title = clean(payload.title ?? current.title, 120);
  const summary = clean(payload.summary ?? current.summary, 800, true);
  const path = clean(payload.path ?? current.path, 160);
  const status = clean(payload.status ?? current.status ?? "live", 20);
  const points = clean(payload.points ?? current.points, 4000, true);
  const sort = Number(payload.sort_order ?? current.sort_order ?? 0);
  if (!LANGS.has(lang) || !SECTIONS.has(section) || !PAGE_STATUSES.has(status)) return { error: "invalid" };
  if (!/^[a-z0-9-]{1,40}$/.test(slug) || !title) return { error: "invalid" };
  if (!Number.isFinite(sort)) return { error: "invalid" };
  return { lang, section, slug, title, summary, path, status, points, sort_order: Math.max(0, Math.min(9999, Math.round(sort))) };
}

async function listPages(env, url, request) {
  if (request) {
    const gate = await requirePermission(request, env, "pages.read");
    if (gate.error) return gate.error;
  }
  const lang = clean(url.searchParams.get("lang") || "", 8);
  const slug = clean(url.searchParams.get("slug") || "", 40).toLowerCase();
  let sql = "SELECT * FROM pages";
  const where = [];
  const binds = [];
  if (LANGS.has(lang)) {
    where.push("lang = ?");
    binds.push(lang);
  }
  if (slug) {
    where.push("slug = ?");
    binds.push(slug);
  }
  if (where.length) sql += " WHERE " + where.join(" AND ");
  sql += " ORDER BY sort_order ASC, id ASC";
  const items = (await env.DB.prepare(sql).bind(...binds).all()).results;
  if (slug) return json({ item: items[0] || null });
  return json({ items });
}

async function createPage(request, env) {
  const gate = await requirePermission(request, env, "pages.write");
  if (gate.error) return gate.error;
  const fields = pageFields(await readPayload(request));
  if (fields.error) return json({ error: fields.error }, 400);
  try {
    const result = await env.DB.prepare(
      `INSERT INTO pages (lang, section, slug, title, summary, path, status, points, sort_order)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(fields.lang, fields.section, fields.slug, fields.title, fields.summary, fields.path, fields.status, fields.points, fields.sort_order).run();
    const saved = await env.DB.prepare("SELECT * FROM pages WHERE id = ?").bind(result.meta.last_row_id).first();
    return json(saved, 201);
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "taken" }, 409);
    throw error;
  }
}

async function updatePage(request, env, id) {
  const gate = await requirePermission(request, env, "pages.write");
  if (gate.error) return gate.error;
  const current = await env.DB.prepare("SELECT * FROM pages WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  const fields = pageFields(await readPayload(request), current);
  if (fields.error) return json({ error: fields.error }, 400);
  try {
    await env.DB.prepare(
      `UPDATE pages SET lang = ?, section = ?, slug = ?, title = ?, summary = ?, path = ?, status = ?, points = ?, sort_order = ? WHERE id = ?`
    ).bind(fields.lang, fields.section, fields.slug, fields.title, fields.summary, fields.path, fields.status, fields.points, fields.sort_order, id).run();
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "taken" }, 409);
    throw error;
  }
  return json(await env.DB.prepare("SELECT * FROM pages WHERE id = ?").bind(id).first());
}

async function deletePage(request, env, id) {
  const gate = await requirePermission(request, env, "pages.write");
  if (gate.error) return gate.error;
  const current = await env.DB.prepare("SELECT id FROM pages WHERE id = ?").bind(id).first();
  if (!current) return json({ error: "not_found" }, 404);
  await env.DB.prepare("DELETE FROM pages WHERE id = ?").bind(id).run();
  return json({ ok: true });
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
