const COOKIE_NAME = "sc_site_session";
const DEFAULT_SESSION_SECONDS = 60 * 60;

function getSessionSeconds(env) {
  const value = Number.parseInt(env.SITE_SESSION_SECONDS || "", 10);
  return Number.isFinite(value) && value > 0 ? value : DEFAULT_SESSION_SECONDS;
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  const cookies = cookieHeader.split(";").map((cookie) => cookie.trim());

  for (const cookie of cookies) {
    const [cookieName, ...cookieValueParts] = cookie.split("=");
    if (cookieName === name) {
      return cookieValueParts.join("=");
    }
  }

  return "";
}

function base64UrlEncode(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function base64UrlEncodeText(value) {
  return btoa(value).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function base64UrlDecodeText(value) {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((value.length + 3) % 4);
  return atob(padded);
}

async function importSigningKey(secret) {
  const encoder = new TextEncoder();

  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function signValue(value, secret) {
  const encoder = new TextEncoder();
  const key = await importSigningKey(secret);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(value));

  return base64UrlEncode(signature);
}

async function createSessionCookie(env) {
  const sessionSeconds = getSessionSeconds(env);
  const expiresAt = Math.floor(Date.now() / 1000) + sessionSeconds;
  const payload = JSON.stringify({ expiresAt });
  const encodedPayload = base64UrlEncodeText(payload);
  const signature = await signValue(encodedPayload, env.SITE_SESSION_SECRET);

  return `${encodedPayload}.${signature}`;
}

async function isValidSession(cookieValue, env) {
  if (!cookieValue || !env.SITE_SESSION_SECRET) {
    return false;
  }

  const [encodedPayload, signature] = cookieValue.split(".");

  if (!encodedPayload || !signature) {
    return false;
  }

  const expectedSignature = await signValue(encodedPayload, env.SITE_SESSION_SECRET);

  if (signature !== expectedSignature) {
    return false;
  }

  try {
    const payload = JSON.parse(base64UrlDecodeText(encodedPayload));
    const now = Math.floor(Date.now() / 1000);

    return typeof payload.expiresAt === "number" && payload.expiresAt > now;
  } catch {
    return false;
  }
}

function safeNextPath(value) {
  if (!value || !value.startsWith("/") || value.startsWith("//")) {
    return "/";
  }

  if (value.startsWith("/login") || value.startsWith("/logout")) {
    return "/";
  }

  return value;
}

function redirect(location, headers = {}) {
  return new Response(null, {
    status: 303,
    headers: {
      Location: location,
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function loginPage({ error = "", next = "/" } = {}) {
  const escapedNext = next.replaceAll("&", "&amp;").replaceAll("\"", "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

  return htmlResponse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Private Site | Scott Canillac</title>
  <meta name="robots" content="noindex, nofollow" />
  <style>
    :root {
      --bg: #f7f3ec;
      --surface: #fffaf2;
      --text: #1f1f1f;
      --muted: #666055;
      --line: #ddd3c3;
      --accent: #2f5d50;
      --accent-dark: #23473d;
      --danger: #9f2d20;
      --shadow: 0 24px 80px rgba(31, 31, 31, 0.12);
    }

    * { box-sizing: border-box; }

    html, body {
      margin: 0;
      min-height: 100%;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      color: var(--text);
      background:
        radial-gradient(circle at top left, rgba(47, 93, 80, 0.16), transparent 30rem),
        linear-gradient(135deg, var(--bg), #eee5d8);
    }

    body {
      display: grid;
      place-items: center;
      padding: 2rem;
    }

    main { width: min(100%, 520px); }

    .card {
      background: rgba(255, 250, 242, 0.9);
      border: 1px solid var(--line);
      border-radius: 28px;
      box-shadow: var(--shadow);
      padding: clamp(2rem, 6vw, 3.25rem);
      backdrop-filter: blur(18px);
    }

    .eyebrow {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      margin: 0 0 1.25rem;
      color: var(--accent);
      font-size: 0.82rem;
      font-weight: 800;
      letter-spacing: 0.08em;
      text-transform: uppercase;
    }

    .dot {
      width: 0.62rem;
      height: 0.62rem;
      border-radius: 999px;
      background: var(--accent);
      box-shadow: 0 0 0 6px rgba(47, 93, 80, 0.12);
    }

    h1 {
      margin: 0;
      font-size: clamp(2.6rem, 10vw, 5rem);
      line-height: 0.92;
      letter-spacing: -0.07em;
    }

    p {
      margin: 1.25rem 0 0;
      color: var(--muted);
      font-size: 1.05rem;
      line-height: 1.6;
    }

    form { margin-top: 2rem; }

    label {
      display: block;
      margin-bottom: 0.55rem;
      color: var(--text);
      font-size: 0.9rem;
      font-weight: 800;
    }

    input {
      width: 100%;
      min-height: 3.25rem;
      border: 1px solid var(--line);
      border-radius: 16px;
      background: rgba(255, 255, 255, 0.6);
      color: var(--text);
      font: inherit;
      padding: 0.85rem 1rem;
      outline: none;
    }

    input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 4px rgba(47, 93, 80, 0.13);
    }

    button {
      width: 100%;
      min-height: 3.25rem;
      margin-top: 1rem;
      border: 1px solid var(--accent);
      border-radius: 999px;
      background: var(--accent);
      color: #fffaf2;
      font: inherit;
      font-weight: 800;
      cursor: pointer;
      transition: transform 160ms ease, background-color 160ms ease, border-color 160ms ease;
    }

    button:hover {
      transform: translateY(-2px);
      background: var(--accent-dark);
      border-color: var(--accent-dark);
    }

    .error {
      margin-top: 1rem;
      border: 1px solid rgba(159, 45, 32, 0.25);
      border-radius: 16px;
      background: rgba(159, 45, 32, 0.08);
      color: var(--danger);
      padding: 0.85rem 1rem;
      font-weight: 700;
    }

    .meta {
      margin-top: 1.25rem;
      color: var(--muted);
      font-size: 0.9rem;
      text-align: center;
    }
  </style>
</head>
<body>
  <main aria-label="Private site login">
    <section class="card">
      <p class="eyebrow"><span class="dot" aria-hidden="true"></span> Private site</p>
      <h1>Scott<br />Canillac</h1>
      <p>This site is password protected while it is being prepared.</p>

      <form method="post" action="/login?next=${encodeURIComponent(escapedNext)}">
        <label for="username">Username</label>
        <input id="username" name="username" type="text" autocomplete="username" required />

        <label for="password" style="margin-top: 1rem;">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required />

        <button type="submit">Enter site</button>
      </form>

      ${error ? `<div class="error" role="alert">${error}</div>` : ""}
      <div class="meta">Your session expires automatically.</div>
    </section>
  </main>
</body>
</html>`);
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const sessionSeconds = getSessionSeconds(env);

  if (!env.SITE_USER || !env.SITE_PASSWORD || !env.SITE_SESSION_SECRET) {
    return htmlResponse("Site login is not fully configured.", 500);
  }

  if (url.pathname === "/logout") {
    return redirect("/login", {
      "Set-Cookie": `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`
    });
  }

  const sessionCookie = getCookie(request, COOKIE_NAME);

  if (await isValidSession(sessionCookie, env)) {
    return context.next();
  }

  if (url.pathname === "/login" && request.method === "POST") {
    const formData = await request.formData();
    const submittedUsername = String(formData.get("username") || "");
    const submittedPassword = String(formData.get("password") || "");
    const next = safeNextPath(url.searchParams.get("next"));

    if (submittedUsername === env.SITE_USER && submittedPassword === env.SITE_PASSWORD) {
      const sessionCookieValue = await createSessionCookie(env);

      return redirect(next, {
        "Set-Cookie": `${COOKIE_NAME}=${sessionCookieValue}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${sessionSeconds}`
      });
    }

    return loginPage({ error: "The username or password was incorrect.", next });
  }

  const next = safeNextPath(url.pathname + url.search);

  return loginPage({ next });
}
