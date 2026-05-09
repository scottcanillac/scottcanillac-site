function unauthorized() {
  return new Response("Authentication required", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="Scott Canillac"',
      "Cache-Control": "no-store"
    }
  });
}

export async function onRequest(context) {
  const username = context.env.SITE_USER;
  const password = context.env.SITE_PASSWORD;

  if (!username || !password) {
    return new Response("Site password is not configured.", {
      status: 500,
      headers: {
        "Cache-Control": "no-store"
      }
    });
  }

  const authorization = context.request.headers.get("Authorization");

  if (!authorization || !authorization.startsWith("Basic ")) {
    return unauthorized();
  }

  const encoded = authorization.slice("Basic ".length);
  const decoded = atob(encoded);
  const separatorIndex = decoded.indexOf(":");

  if (separatorIndex === -1) {
    return unauthorized();
  }

  const submittedUsername = decoded.slice(0, separatorIndex);
  const submittedPassword = decoded.slice(separatorIndex + 1);

  if (submittedUsername === username && submittedPassword === password) {
    return context.next();
  }

  return unauthorized();
}
