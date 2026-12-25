const LOGIN_ATTEMPTS_PREFIX = "login-attempt:";
const SESSION_COOKIE = "jarvis_site_session";
const SESSION_LIFETIME_SECONDS = 8 * 60 * 60;
const PASSWORD_ITERATIONS = 210_000;
const MAX_LOGIN_ATTEMPTS = 8;
const LOGIN_ATTEMPT_TTL_SECONDS = 15 * 60;
const textEncoder = new TextEncoder();
const loginAttemptTtlMilliseconds = LOGIN_ATTEMPT_TTL_SECONDS * 1000;
let sessionSigningKeyValue;
let sessionSigningKeyPromise;

class AuthStateUnavailable extends Error {}

function authStateStub(env) {
  const id = env.AUTH_STATE.idFromName("site-auth");
  return env.AUTH_STATE.get(id);
}

async function authStateRequest(env, path, init = {}) {
  try {
    const response = await authStateStub(env).fetch(
      new Request(`https://jarvis-auth.internal${path}`, init),
    );
    if (!response.ok) throw new AuthStateUnavailable();
    return response.status === 204 ? null : await response.json();
  } catch (error) {
    if (error instanceof AuthStateUnavailable) throw error;
    throw new AuthStateUnavailable();
  }
}

function responseHeaders(contentType) {
  return new Headers({
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
      + "img-src 'self' data:; form-action 'self'; base-uri 'none'; "
      + "frame-ancestors 'none'; object-src 'none'",
    "Content-Type": contentType,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  });
}

function htmlResponse(body, status = 200, extraHeaders = {}) {
  const headers = responseHeaders("text/html; charset=utf-8");
  for (const [name, value] of Object.entries(extraHeaders)) {
    headers.set(name, value);
  }
  return new Response(body, { status, headers });
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  const headers = responseHeaders("application/json; charset=utf-8");
  for (const [name, value] of Object.entries(extraHeaders)) {
    headers.set(name, value);
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function loginPage(message = "") {
  const notice = message
    ? `<p role="status">${message}</p>`
    : "";
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#07131d">
    <title>Unlock J.A.R.V.I.S.</title>
    <style>
      :root { color-scheme: dark; font-family: "Segoe UI", system-ui, sans-serif; color: #edf7ff; background: #05080d; }
      * { box-sizing: border-box; }
      body { min-height: 100vh; display: grid; place-items: center; margin: 0; padding: 20px; }
      main { width: min(420px, 100%); padding: 28px; border: 1px solid #70dbff55; border-radius: 16px; background: #0b121b; }
      .eyebrow { color: #70dbff; font-size: .75rem; font-weight: 800; letter-spacing: .16em; }
      h1 { margin: 12px 0; }
      p, label { color: #b4c5d2; line-height: 1.6; }
      input { width: 100%; margin-top: 8px; padding: 12px; border: 1px solid #ffffff33; border-radius: 8px; color: #edf7ff; background: #05080d; }
      button { width: 100%; min-height: 44px; margin-top: 16px; border: 0; border-radius: 8px; color: #07131d; background: #70dbff; font-weight: 800; cursor: pointer; }
      [role="status"] { color: #ffb5a8; }
    </style>
  </head>
  <body>
    <main>
      <span class="eyebrow">PRIVATE J.A.R.V.I.S. SITE</span>
      <h1>Enter access password</h1>
      <p>This site is protected. The password is provided by the site owner.</p>
      ${notice}
      <form method="post" action="/__jarvis/login">
        <label for="password">Website password</label>
        <input id="password" name="password" type="password" minlength="16"
          maxlength="128" autocomplete="current-password" required autofocus>
        <button type="submit">CONTINUE</button>
      </form>
    </main>
  </body>
</html>`;
}

function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function hasStrongSecret(value) {
  return typeof value === "string" && textEncoder.encode(value).length >= 32;
}

async function hashPassword(password, salt, iterations = PASSWORD_ITERATIONS) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations,
    },
    keyMaterial,
    256,
  );
  return new Uint8Array(derivedBits);
}

function equalBytes(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference === 0;
}

async function savePassword(password, env) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const derived = await hashPassword(password, salt);
  return authStateRequest(env, "/password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      salt: base64UrlEncode(salt),
      hash: base64UrlEncode(derived),
      iterations: PASSWORD_ITERATIONS,
    }),
  });
}

async function getSessionSigningKey(env) {
  if (sessionSigningKeyValue !== env.SESSION_SIGNING_KEY) {
    sessionSigningKeyValue = env.SESSION_SIGNING_KEY;
    sessionSigningKeyPromise = crypto.subtle.importKey(
      "raw",
      textEncoder.encode(sessionSigningKeyValue || ""),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"],
    );
  }
  return sessionSigningKeyPromise;
}

async function createSession(env, version) {
  const expiresAt = Math.floor(Date.now() / 1000) + SESSION_LIFETIME_SECONDS;
  const nonce = base64UrlEncode(crypto.getRandomValues(new Uint8Array(24)));
  const payload = `${expiresAt}.${version}.${nonce}`;
  const signature = await crypto.subtle.sign(
    "HMAC",
    await getSessionSigningKey(env),
    textEncoder.encode(payload),
  );
  return `${payload}.${base64UrlEncode(new Uint8Array(signature))}`;
}

function readCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  for (const part of cookieHeader.split(";")) {
    const [key, ...valueParts] = part.trim().split("=");
    if (key === name) return valueParts.join("=");
  }
  return null;
}

async function isAuthenticated(request, env, currentVersion) {
  const cookie = readCookie(request, SESSION_COOKIE);
  if (!cookie) return false;
  const parts = cookie.split(".");
  if (parts.length !== 4) return false;
  const [expiresAtText, version, nonce, signatureText] = parts;
  const expiresAt = Number(expiresAtText);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now() / 1000) {
    return false;
  }
  if (version !== currentVersion) return false;
  try {
    const payload = `${expiresAtText}.${version}.${nonce}`;
    return await crypto.subtle.verify(
      "HMAC",
      await getSessionSigningKey(env),
      base64UrlDecode(signatureText),
      textEncoder.encode(payload),
    );
  } catch {
    return false;
  }
}

async function loginAttemptKey(request) {
  const address = request.headers.get("CF-Connecting-IP") || "unknown";
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(address));
  return `${LOGIN_ATTEMPTS_PREFIX}${base64UrlEncode(new Uint8Array(digest))}`;
}

async function getLoginAttempts(env, key) {
  const result = await authStateRequest(
    env,
    `/attempts/${encodeURIComponent(key.slice(LOGIN_ATTEMPTS_PREFIX.length))}`,
  );
  return result.count;
}

async function recordLoginFailure(env, key) {
  return authStateRequest(
    env,
    `/attempts/${encodeURIComponent(key.slice(LOGIN_ATTEMPTS_PREFIX.length))}`,
    { method: "POST" },
  );
}

async function clearLoginAttempts(env, key) {
  return authStateRequest(
    env,
    `/attempts/${encodeURIComponent(key.slice(LOGIN_ATTEMPTS_PREFIX.length))}`,
    { method: "DELETE" },
  );
}

function allowedLocalOrigin(origin) {
  if (!origin) return null;
  try {
    const parsed = new URL(origin);
    if (
      parsed.protocol === "http:" &&
      ["127.0.0.1", "localhost", "::1", "[::1]"].includes(parsed.hostname) &&
      parsed.origin === origin
    ) {
      return origin;
    }
  } catch {
    return null;
  }
  return null;
}

function adminCorsHeaders(origin) {
  return {
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Max-Age": "600",
    Vary: "Origin",
  };
}

function constantTimeTextEqual(left, right) {
  const leftBytes = textEncoder.encode(left);
  const rightBytes = textEncoder.encode(right);
  if (leftBytes.length !== rightBytes.length) return false;
  let difference = 0;
  for (let index = 0; index < leftBytes.length; index += 1) {
    difference |= leftBytes[index] ^ rightBytes[index];
  }
  return difference === 0;
}

async function handleLogin(request, env) {
  if (request.method !== "POST") {
    return htmlResponse(loginPage(), 405, { Allow: "POST" });
  }
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) {
    return htmlResponse(loginPage("The request could not be verified."), 403);
  }
  if (!request.headers.get("Content-Type")?.startsWith("application/x-www-form-urlencoded")) {
    return htmlResponse(loginPage("The request could not be verified."), 415);
  }
  const snapshot = await authStateRequest(env, "/snapshot");
  const passwordRecord = snapshot.passwordRecord;
  if (!passwordRecord) {
    return htmlResponse(loginPage("The site owner has not configured access yet."), 503);
  }

  const attemptKey = await loginAttemptKey(request);
  const attempts = await getLoginAttempts(env, attemptKey);
  if (attempts >= MAX_LOGIN_ATTEMPTS) {
    return htmlResponse(loginPage("Too many attempts. Try again later."), 429, {
      "Retry-After": String(LOGIN_ATTEMPT_TTL_SECONDS),
    });
  }

  const form = await request.formData();
  const password = form.get("password");
  let matches = false;
  if (
    typeof password === "string" &&
    [...password].length >= 16 &&
    [...password].length <= 128
  ) {
    try {
      if (
        !Number.isInteger(passwordRecord.iterations) ||
        passwordRecord.iterations < 100_000 ||
        passwordRecord.iterations > 500_000 ||
        typeof passwordRecord.salt !== "string" ||
        typeof passwordRecord.hash !== "string"
      ) {
        return htmlResponse(loginPage("The access service is temporarily unavailable."), 503);
      }
      const derived = await hashPassword(
        password,
        base64UrlDecode(passwordRecord.salt),
        passwordRecord.iterations,
      );
      matches = equalBytes(derived, base64UrlDecode(passwordRecord.hash));
    } catch {
      return htmlResponse(loginPage("The access service is temporarily unavailable."), 503);
    }
  }
  if (!matches) {
    await recordLoginFailure(env, attemptKey);
    return htmlResponse(loginPage("Password not accepted."), 401);
  }

  await clearLoginAttempts(env, attemptKey);
  const token = await createSession(env, snapshot.version);
  return new Response(null, {
    status: 303,
    headers: {
      ...Object.fromEntries(responseHeaders("text/plain; charset=utf-8")),
      Location: "/",
      "Set-Cookie": `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_LIFETIME_SECONDS}`,
    },
  });
}

async function handleAdminPasswordChange(request, env) {
  const originHeader = request.headers.get("Origin");
  const localOrigin = originHeader ? allowedLocalOrigin(originHeader) : null;
  if (originHeader && !localOrigin) {
    return jsonResponse({ error: "Origin not allowed." }, 403);
  }
  const cors = localOrigin ? adminCorsHeaders(localOrigin) : {};
  if (request.method === "OPTIONS") {
    if (!localOrigin) {
      return jsonResponse({ error: "Origin not allowed." }, 403);
    }
    const headers = responseHeaders("text/plain; charset=utf-8");
    for (const [name, value] of Object.entries(cors)) headers.set(name, value);
    return new Response(null, { status: 204, headers });
  }
  if (request.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405, { ...cors, Allow: "POST, OPTIONS" });
  }
  const suppliedToken = request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "") || "";
  if (
    !env.JARVIS_ADMIN_TOKEN ||
    !constantTimeTextEqual(suppliedToken, env.JARVIS_ADMIN_TOKEN)
  ) {
    return jsonResponse({ error: "Owner authorization failed." }, 401, cors);
  }
  if (!request.headers.get("Content-Type")?.startsWith("application/json")) {
    return jsonResponse({ error: "JSON content is required." }, 415, cors);
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid request." }, 400, cors);
  }
  if (
    !body ||
    typeof body !== "object" ||
    typeof body.password !== "string" ||
    [...body.password].length < 16 ||
    [...body.password].length > 128
  ) {
    return jsonResponse({ error: "Password must contain 16 to 128 characters." }, 422, cors);
  }
  await savePassword(body.password, env);
  return jsonResponse({ updated: true }, 200, cors);
}

function handleLogout(request) {
  if (request.method !== "POST") {
    return htmlResponse(loginPage(), 405, { Allow: "POST" });
  }
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) {
    return htmlResponse(loginPage("The request could not be verified."), 403);
  }
  return new Response(null, {
    status: 303,
    headers: {
      ...Object.fromEntries(responseHeaders("text/plain; charset=utf-8")),
      Location: "/",
      "Set-Cookie": `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`,
    },
  });
}

async function serveProtectedAsset(request, env) {
  const snapshot = await authStateRequest(env, "/snapshot");
  if (!snapshot.passwordRecord) {
    return htmlResponse(
      loginPage("The site owner has not configured access yet."),
      503,
    );
  }
  if (!(await isAuthenticated(request, env, snapshot.version))) {
    return htmlResponse(loginPage());
  }
  const assetResponse = await env.ASSETS.fetch(request);
  if (assetResponse.status === 404) {
    return htmlResponse("Not found.", 404);
  }
  const headers = responseHeaders(
    assetResponse.headers.get("Content-Type") || "application/octet-stream",
  );
  return new Response(assetResponse.body, {
    status: assetResponse.status,
    headers,
  });
}

export default {
  async fetch(request, env) {
    if (
      !env.AUTH_STATE ||
      !hasStrongSecret(env.SESSION_SIGNING_KEY) ||
      !hasStrongSecret(env.JARVIS_ADMIN_TOKEN)
    ) {
      return new Response("Access service is not configured.", {
        status: 503,
        headers: responseHeaders("text/plain; charset=utf-8"),
      });
    }
    try {
      const url = new URL(request.url);
      if (url.pathname === "/__jarvis/login") {
        return await handleLogin(request, env);
      }
      if (url.pathname === "/__jarvis/logout") {
        return handleLogout(request);
      }
      if (url.pathname === "/__jarvis/admin/password") {
        return await handleAdminPasswordChange(request, env);
      }
      return await serveProtectedAsset(request, env);
    } catch (error) {
      if (error instanceof AuthStateUnavailable) {
        return new Response("Access service is temporarily unavailable.", {
          status: 503,
          headers: responseHeaders("text/plain; charset=utf-8"),
        });
      }
      throw error;
    }
  },
};

export class SiteAuthState {
  constructor(ctx) {
    this.ctx = ctx;
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/snapshot" && request.method === "GET") {
      return Response.json({
        passwordRecord: await this.ctx.storage.get("password") || null,
        version: String(await this.ctx.storage.get("version") || "0"),
      });
    }

    const attemptMatch = url.pathname.match(/^\/attempts\/([A-Za-z0-9_-]+)$/);
    if (attemptMatch) {
      const key = `${LOGIN_ATTEMPTS_PREFIX}${attemptMatch[1]}`;
      if (request.method === "GET") {
        const result = await this.ctx.storage.transaction(async (storage) => {
          const entry = await storage.get(key);
          if (!entry || entry.expiresAt <= Date.now()) {
            await storage.delete(key);
            return { count: 0 };
          }
          return { count: entry.count };
        });
        return Response.json(result);
      }
      if (request.method === "POST") {
        const expiresAt = await this.ctx.storage.transaction(async (storage) => {
          const current = await storage.get(key);
          const now = Date.now();
          const count = current && current.expiresAt > now ? current.count + 1 : 1;
          const nextExpiry = current && current.expiresAt > now
            ? current.expiresAt
            : now + loginAttemptTtlMilliseconds;
          await storage.put(key, { count, expiresAt: nextExpiry });
          return nextExpiry;
        });
        const currentAlarm = await this.ctx.storage.getAlarm();
        if (currentAlarm === null || expiresAt < currentAlarm) {
          await this.ctx.storage.setAlarm(expiresAt);
        }
        return new Response(null, { status: 204 });
      }
      if (request.method === "DELETE") {
        await this.ctx.storage.delete(key);
        return new Response(null, { status: 204 });
      }
      return new Response(null, { status: 405, headers: { Allow: "GET, POST, DELETE" } });
    }

    if (url.pathname === "/password" && request.method === "POST") {
      let passwordRecord;
      try {
        passwordRecord = await request.json();
      } catch {
        return new Response(null, { status: 400 });
      }
      if (
        !passwordRecord ||
        typeof passwordRecord.salt !== "string" ||
        typeof passwordRecord.hash !== "string" ||
        !Number.isInteger(passwordRecord.iterations) ||
        passwordRecord.iterations < 100_000 ||
        passwordRecord.iterations > 500_000
      ) {
        return new Response(null, { status: 422 });
      }
      const version = await this.ctx.storage.transaction(async (storage) => {
        const nextVersion = Number(await storage.get("version") || "0") + 1;
        await storage.put("password", passwordRecord);
        await storage.put("version", String(nextVersion));
        return nextVersion;
      });
      return Response.json({ version: String(version) });
    }

    return new Response(null, { status: 404 });
  }

  async alarm() {
    const now = Date.now();
    const attempts = await this.ctx.storage.list({
      prefix: LOGIN_ATTEMPTS_PREFIX,
      limit: 1000,
    });
    let nextAlarm = null;
    for (const [key, entry] of attempts) {
      if (entry.expiresAt <= now) {
        await this.ctx.storage.delete(key);
      } else if (nextAlarm === null || entry.expiresAt < nextAlarm) {
        nextAlarm = entry.expiresAt;
      }
    }
    if (nextAlarm !== null) await this.ctx.storage.setAlarm(nextAlarm);
  }
}
