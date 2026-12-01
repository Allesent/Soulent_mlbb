const SESSION_TTL_SECONDS = 8 * 60 * 60;
const TELEGRAM_AUTH_MAX_AGE_SECONDS = 5 * 60;
const CONTENT_KEYS = new Set(["rules", "activity", "admins", "vacancies", "banners", "links"]);

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
  });
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  const allowed = env.ALLOWED_ORIGIN;
  if (!origin || origin !== allowed) return {};
  return {
    "access-control-allow-origin": allowed,
    "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
    "access-control-allow-headers": "Content-Type, Authorization",
    "access-control-max-age": "86400",
    "vary": "Origin"
  };
}

function withCors(response, request, env) {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(corsHeaders(request, env))) headers.set(k, v);
  return new Response(response.body, { status: response.status, headers });
}

async function readJson(request, maxBytes = 1_000_000) {
  const text = await request.text();
  if (text.length > maxBytes) throw new Error("REQUEST_TOO_LARGE");
  return JSON.parse(text || "{}");
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifyTelegramAuth(payload, botToken) {
  if (!payload || typeof payload !== "object" || typeof payload.hash !== "string") return false;
  const authDate = Number(payload.auth_date);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(authDate) || authDate > now + 30 || now - authDate > TELEGRAM_AUTH_MAX_AGE_SECONDS) return false;

  const entries = Object.entries(payload)
    .filter(([key, value]) => key !== "hash" && value !== undefined && value !== null)
    .map(([key, value]) => [key, String(value)])
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const checkString = entries.map(([key, value]) => `${key}=${value}`).join("\n");

  const secret = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(botToken));
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(checkString));
  const expected = [...new Uint8Array(signature)].map(x => x.toString(16).padStart(2, "0")).join("");
  return safeEqual(expected, payload.hash.toLowerCase());
}

async function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map(x => x.toString(16).padStart(2, "0")).join("");
}

async function audit(env, actor, action, target = null, details = null) {
  await env.DB.prepare(
    "INSERT INTO audit_log (actor_telegram_id, action, target, details_json) VALUES (?, ?, ?, ?)"
  ).bind(String(actor), action, target, details ? JSON.stringify(details) : null).run();
}

async function getUser(request, env) {
  const header = request.headers.get("Authorization") || "";
  const match = header.match(/^Bearer ([a-f0-9]{64})$/i);
  if (!match) return null;
  const tokenHash = await sha256Hex(match[1]);
  const row = await env.DB.prepare(
    "SELECT s.telegram_id, s.expires_at, a.display_name, a.username, a.permissions_json, a.active " +
    "FROM sessions s LEFT JOIN admins a ON a.telegram_id = s.telegram_id " +
    "WHERE s.token_hash = ?"
  ).bind(tokenHash).first();

  const ownerId = String(env.OWNER_TELEGRAM_ID || "");
  if (!row || row.expires_at < Math.floor(Date.now() / 1000)) {
    if (row) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    return null;
  }

  const isOwner = ownerId && row.telegram_id === ownerId;
  if (!isOwner && (!row.active || !row.permissions_json)) return null;

  let permissions = [];
  if (!isOwner) {
    try { permissions = JSON.parse(row.permissions_json || "[]"); } catch { permissions = []; }
  }
  return {
    id: row.telegram_id,
    name: isOwner ? "Владелец Soullent" : row.display_name,
    username: row.username || null,
    role: isOwner ? "owner" : "editor",
    permissions,
    isOwner
  };
}

function canEdit(user, key) {
  return user?.isOwner || user?.permissions?.includes(key);
}

async function requireUser(request, env) {
  const user = await getUser(request, env);
  return user;
}

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (method === "OPTIONS") return new Response(null, { status: 204 });
  if (!path.startsWith("/api/")) return json({ error: "NOT_FOUND" }, 404);

  if (method === "POST" && path === "/api/auth/telegram") {
    if (!env.TELEGRAM_BOT_TOKEN || !env.OWNER_TELEGRAM_ID) {
      return json({ error: "SERVER_NOT_CONFIGURED" }, 503);
    }
    let payload;
    try { payload = await readJson(request, 20_000); } catch { return json({ error: "INVALID_JSON" }, 400); }
    const valid = await verifyTelegramAuth(payload, env.TELEGRAM_BOT_TOKEN);
    if (!valid || !payload.id) return json({ error: "TELEGRAM_AUTH_INVALID" }, 401);

    const telegramId = String(payload.id);
    const isOwner = telegramId === String(env.OWNER_TELEGRAM_ID);
    let admin = null;
    if (!isOwner) {
      admin = await env.DB.prepare(
        "SELECT telegram_id, active FROM admins WHERE telegram_id = ?"
      ).bind(telegramId).first();
      if (!admin || admin.active !== 1) return json({ error: "ACCESS_DENIED" }, 403);
    }

    const token = await randomToken();
    const tokenHash = await sha256Hex(token);
    const expiresAt = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
    await env.DB.prepare("INSERT INTO sessions (token_hash, telegram_id, expires_at) VALUES (?, ?, ?)")
      .bind(tokenHash, telegramId, expiresAt).run();

    await audit(env, telegramId, "login", null, { username: payload.username || null });
    return json({ token, expiresAt });
  }

  if (method === "POST" && path === "/api/logout") {
    const header = request.headers.get("Authorization") || "";
    const match = header.match(/^Bearer ([a-f0-9]{64})$/i);
    if (match) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
      .bind(await sha256Hex(match[1])).run();
    return json({ ok: true });
  }

  if (method === "GET" && path === "/api/me") {
    const user = await requireUser(request, env);
    return user ? json({ user }) : json({ error: "UNAUTHORIZED" }, 401);
  }

  if (method === "GET" && path === "/api/content") {
    const key = url.searchParams.get("key");
    if (!key || !CONTENT_KEYS.has(key)) return json({ error: "INVALID_CONTENT_KEY" }, 400);
    const row = await env.DB.prepare("SELECT content_json, updated_at FROM site_content WHERE content_key = ?")
      .bind(key).first();
    if (!row) return json({ key, content: null, updatedAt: null });
    try { return json({ key, content: JSON.parse(row.content_json), updatedAt: row.updated_at }); }
    catch { return json({ error: "CONTENT_CORRUPT" }, 500); }
  }

  if (path === "/api/admin/users" && method === "GET") {
    const user = await requireUser(request, env);
    if (!user?.isOwner) return json({ error: "FORBIDDEN" }, user ? 403 : 401);
    const result = await env.DB.prepare(
      "SELECT telegram_id, display_name, username, permissions_json, active, added_by, created_at, updated_at " +
      "FROM admins ORDER BY created_at DESC"
    ).all();
    return json({ users: (result.results || []).map(row => ({
      ...row, permissions: JSON.parse(row.permissions_json || "[]")
    })) });
  }

  if (path === "/api/admin/users" && method === "POST") {
    const user = await requireUser(request, env);
    if (!user?.isOwner) return json({ error: "FORBIDDEN" }, user ? 403 : 401);
    let body;
    try { body = await readJson(request, 20_000); } catch { return json({ error: "INVALID_JSON" }, 400); }
    const id = String(body.telegramId || "").trim();
    const name = String(body.displayName || "").trim().slice(0, 100);
    const username = String(body.username || "").trim().replace(/^@/, "").slice(0, 64) || null;
    const allowed = ["rules", "activity", "admins", "vacancies", "banners", "links"];
    const permissions = Array.isArray(body.permissions)
      ? [...new Set(body.permissions.filter(p => allowed.includes(p)))] : [];
    if (!/^[0-9]{3,20}$/.test(id) || !name || !permissions.length || id === user.id) {
      return json({ error: "INVALID_EDITOR" }, 400);
    }
    await env.DB.prepare(
      "INSERT INTO admins (telegram_id, display_name, username, permissions_json, added_by) " +
      "VALUES (?, ?, ?, ?, ?) ON CONFLICT(telegram_id) DO UPDATE SET " +
      "display_name=excluded.display_name, username=excluded.username, permissions_json=excluded.permissions_json, " +
      "active=1, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')"
    ).bind(id, name, username, JSON.stringify(permissions), user.id).run();
    await audit(env, user.id, "editor_upsert", id, { permissions });
    return json({ ok: true });
  }

  const userMatch = path.match(/^\/api\/admin\/users\/([0-9]+)$/);
  if (userMatch && method === "PATCH") {
    const user = await requireUser(request, env);
    if (!user?.isOwner) return json({ error: "FORBIDDEN" }, user ? 403 : 401);
    const id = userMatch[1];
    let body;
    try { body = await readJson(request, 20_000); } catch { return json({ error: "INVALID_JSON" }, 400); }
    const allowed = ["rules", "activity", "admins", "vacancies", "banners", "links"];
    const permissions = Array.isArray(body.permissions)
      ? [...new Set(body.permissions.filter(p => allowed.includes(p)))] : [];
    const active = body.active === false ? 0 : 1;
    await env.DB.prepare(
      "UPDATE admins SET permissions_json=?, active=?, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE telegram_id=?"
    ).bind(JSON.stringify(permissions), active, id).run();
    await env.DB.prepare("DELETE FROM sessions WHERE telegram_id = ?").bind(id).run();
    await audit(env, user.id, "editor_update", id, { permissions, active });
    return json({ ok: true });
  }

  if (userMatch && method === "DELETE") {
    const user = await requireUser(request, env);
    if (!user?.isOwner) return json({ error: "FORBIDDEN" }, user ? 403 : 401);
    const id = userMatch[1];
    await env.DB.prepare("DELETE FROM sessions WHERE telegram_id = ?").bind(id).run();
    await env.DB.prepare("DELETE FROM admins WHERE telegram_id = ?").bind(id).run();
    await audit(env, user.id, "editor_remove", id);
    return json({ ok: true });
  }

  const contentMatch = path.match(/^\/api\/content\/([a-z]+)$/);
  if (contentMatch && method === "PUT") {
    const key = contentMatch[1];
    if (!CONTENT_KEYS.has(key)) return json({ error: "INVALID_CONTENT_KEY" }, 400);
    const user = await requireUser(request, env);
    if (!user) return json({ error: "UNAUTHORIZED" }, 401);
    if (!canEdit(user, key)) return json({ error: "FORBIDDEN" }, 403);

    let body;
    try { body = await readJson(request, 1_000_000); } catch { return json({ error: "INVALID_JSON_OR_TOO_LARGE" }, 400); }
    const serialized = JSON.stringify(body.content);
    if (serialized === undefined || serialized.length > 900_000) return json({ error: "INVALID_CONTENT" }, 400);

    await env.DB.prepare(
      "INSERT INTO site_content (content_key, content_json, updated_by) VALUES (?, ?, ?) " +
      "ON CONFLICT(content_key) DO UPDATE SET content_json=excluded.content_json, updated_by=excluded.updated_by, " +
      "updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')"
    ).bind(key, serialized, user.id).run();
    await audit(env, user.id, "content_update", key, { bytes: serialized.length });
    return json({ ok: true, key });
  }

  if (method === "GET" && path === "/api/admin/audit") {
    const user = await requireUser(request, env);
    if (!user?.isOwner) return json({ error: "FORBIDDEN" }, user ? 403 : 401);
    const result = await env.DB.prepare(
      "SELECT actor_telegram_id, action, target, details_json, created_at FROM audit_log ORDER BY id DESC LIMIT 100"
    ).all();
    return json({ entries: result.results || [] });
  }

  return json({ error: "NOT_FOUND" }, 404);
}

export default {
  async fetch(request, env) {
    const response = await handle(request, env);
    return withCors(response, request, env);
  }
};
