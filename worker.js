const WORKER_ORIGIN = "https://eco-radar-ai.exotic-txq.workers.dev";

function getCorsHeaders(request) {
  const origin = request.headers.get("Origin") || "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Vary": "Origin"
  };
}

function jsonResponse(data, status = 200, corsHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json"
    }
  });
}

async function hashPassword(password, salt) {
  const encoder = new TextEncoder();
  const data = encoder.encode(`${salt}:${password}`);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function createSessionToken(userId, secretSeed) {
  const payload = JSON.stringify({
    uid: userId,
    exp: Date.now() + 30 * 24 * 60 * 60 * 1000 // 30 days
  });
  const encodedPayload = btoa(payload);
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secretSeed || "eco-radar-secret-key"),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(encodedPayload));
  const encodedSig = Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `${encodedPayload}.${encodedSig}`;
}

async function verifySessionToken(token, secretSeed) {
  if (!token || !token.includes(".")) return null;
  const [encodedPayload, encodedSig] = token.split(".");
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secretSeed || "eco-radar-secret-key"),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const sigBytes = new Uint8Array(
    (encodedSig.match(/.{1,2}/g) || []).map((byte) => parseInt(byte, 16))
  );
  const valid = await crypto.subtle.verify("HMAC", key, sigBytes, encoder.encode(encodedPayload));
  if (!valid) return null;
  const parsed = JSON.parse(atob(encodedPayload));
  if (!parsed.exp || Date.now() > parsed.exp) return null;
  return parsed.uid;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const corsHeaders = getCorsHeaders(request);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // 1. PUBLIC AUTH CONFIG (Client IDs for Frontend)
    if (url.pathname === "/api/auth/config" && request.method === "GET") {
      return jsonResponse(
        {
          googleClientId: (env.GOOGLE_CLIENT_ID || "").trim(),
          githubEnabled: Boolean((env.GITHUB_CLIENT_ID || "").trim())
        },
        200,
        corsHeaders
      );
    }

    // 2. EMAIL / MOBILE + PASSWORD SIGN UP, LOGIN & SESSION SYNC
    if (url.pathname === "/api/account" && request.method === "POST") {
      try {
        if (!env.ECO_USERS) {
          return jsonResponse({ error: "ECO_USERS KV binding missing." }, 500, corsHeaders);
        }

        const body = await request.json();
        const action = body.action;

        // SIGN UP
        if (action === "signup") {
          const name = (body.name || "").trim();
          const email = (body.email || "").trim().toLowerCase();
          const mobile = (body.mobile || "").replace(/\D/g, "").slice(-10);
          const password = body.password || "";

          if (!name || !email || mobile.length !== 10 || password.length < 8) {
            return jsonResponse(
              { error: "Name, valid Email, 10-digit Mobile Number, aur kam se kam 8-character Password zaroori hai." },
              400,
              corsHeaders
            );
          }

          const existingByEmail = await env.ECO_USERS.get(`lookup:email:${email}`);
          const existingByMobile = await env.ECO_USERS.get(`lookup:mobile:${mobile}`);

          if (existingByEmail || existingByMobile) {
            return jsonResponse(
              { error: "Yeh Mobile Number ya Email pehle se registered hai. Kripya Login karein." },
              409,
              corsHeaders
            );
          }

          const userId = `usr_${crypto.randomUUID()}`;
          const salt = crypto.randomUUID();
          const passwordHash = await hashPassword(password, salt);

          const userRecord = {
            id: userId,
            name,
            email,
            mobile,
            salt,
            passwordHash,
            provider: "email",
            language: body.language || "en",
            nodes: body.nodes || [],
            createdAt: new Date().toISOString()
          };

          await env.ECO_USERS.put(`user:${userId}`, JSON.stringify(userRecord));
          await env.ECO_USERS.put(`lookup:email:${email}`, userId);
          await env.ECO_USERS.put(`lookup:mobile:${mobile}`, userId);

          const token = await createSessionToken(userId, env.GEMINI_API_KEY);
          const { salt: _s, passwordHash: _p, ...safeUser } = userRecord;

          return jsonResponse({ ok: true, token, user: safeUser }, 200, corsHeaders);
        }

        // LOGIN (Email OR 10-digit Mobile + Password)
        if (action === "login") {
          const identifier = (body.identifier || body.email || "").trim().toLowerCase();
          const password = body.password || "";

          if (!identifier || !password) {
            return jsonResponse({ error: "Email ya Mobile Number aur Password daalein." }, 400, corsHeaders);
          }

          const cleanDigits = identifier.replace(/\D/g, "");
          const lookupKey =
            cleanDigits.length === 10 && !identifier.includes("@")
              ? `lookup:mobile:${cleanDigits}`
              : `lookup:email:${identifier}`;

          const userId = await env.ECO_USERS.get(lookupKey);
          if (!userId) {
            return jsonResponse({ error: "Incorrect password or account not found." }, 401, corsHeaders);
          }

          const userRecord = await env.ECO_USERS.get(`user:${userId}`, "json");
          if (!userRecord || !userRecord.passwordHash || !userRecord.salt) {
            return jsonResponse(
              { error: "Yeh account Google ya GitHub se bana hai. Kripya usi button se login karein." },
              401,
              corsHeaders
            );
          }

          const computedHash = await hashPassword(password, userRecord.salt);
          if (computedHash !== userRecord.passwordHash) {
            return jsonResponse({ error: "Incorrect password or account not found." }, 401, corsHeaders);
          }

          const token = await createSessionToken(userId, env.GEMINI_API_KEY);
          const { salt: _s, passwordHash: _p, ...safeUser } = userRecord;

          return jsonResponse({ ok: true, token, user: safeUser }, 200, corsHeaders);
        }

        // VERIFY SAVED SESSION / SYNC PROFILE
        if (action === "sync" || action === "session") {
          const uid = await verifySessionToken(body.token, env.GEMINI_API_KEY);
          if (!uid) {
            return jsonResponse({ error: "Session expired" }, 401, corsHeaders);
          }
          const userRecord = await env.ECO_USERS.get(`user:${uid}`, "json");
          if (!userRecord) {
            return jsonResponse({ error: "User not found" }, 404, corsHeaders);
          }
          if (action === "sync") {
            if (body.language) userRecord.language = body.language;
            if (Array.isArray(body.nodes)) userRecord.nodes = body.nodes;
            await env.ECO_USERS.put(`user:${uid}`, JSON.stringify(userRecord));
          }
          const { salt: _s, passwordHash: _p, ...safeUser } = userRecord;
          return jsonResponse({ ok: true, user: safeUser }, 200, corsHeaders);
        }

        return jsonResponse({ error: "Invalid action" }, 400, corsHeaders);
      } catch (err) {
        return jsonResponse({ error: err.message }, 500, corsHeaders);
      }
    }

    // 3. GOOGLE SIGN-IN VERIFICATION (POST /api/auth/google)
    if (url.pathname === "/api/auth/google" && request.method === "POST") {
      try {
        const googleClientId = (env.GOOGLE_CLIENT_ID || "").trim();
        if (!googleClientId) {
          return jsonResponse(
            { error: "GOOGLE_CLIENT_ID is not configured in Cloudflare Secrets." },
            500,
            corsHeaders
          );
        }

        const { credential } = await request.json();
        if (!credential) {
          return jsonResponse({ error: "Google credential missing." }, 400, corsHeaders);
        }

        const verifyRes = await fetch(
          `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`
        );
        const claims = await verifyRes.json();

        if (!verifyRes.ok || claims.aud !== googleClientId) {
          return jsonResponse({ error: "Google token verification failed." }, 401, corsHeaders);
        }

        const email = (claims.email || "").toLowerCase();
        let userId = env.ECO_USERS ? await env.ECO_USERS.get(`lookup:email:${email}`) : null;
        let userRecord = userId && env.ECO_USERS ? await env.ECO_USERS.get(`user:${userId}`, "json") : null;

        if (!userRecord) {
          userId = `usr_${crypto.randomUUID()}`;
          userRecord = {
            id: userId,
            name: claims.name || email.split("@")[0],
            email,
            avatar: claims.picture || "",
            provider: "google",
            language: "en",
            nodes: [],
            createdAt: new Date().toISOString()
          };
          if (env.ECO_USERS) {
            await env.ECO_USERS.put(`user:${userId}`, JSON.stringify(userRecord));
            await env.ECO_USERS.put(`lookup:email:${email}`, userId);
          }
        }

        const token = await createSessionToken(userRecord.id, env.GEMINI_API_KEY);
        const { salt: _s, passwordHash: _p, ...safeUser } = userRecord;

        return jsonResponse({ ok: true, token, user: safeUser }, 200, corsHeaders);
      } catch (err) {
        return jsonResponse({ error: "Google Auth Error: " + err.message }, 500, corsHeaders);
      }
    }

    // 4. GITHUB OAUTH START (GET /api/auth/github)
    if (url.pathname === "/api/auth/github" && request.method === "GET") {
      const clientId = (env.GITHUB_CLIENT_ID || "").trim();
      if (!clientId) {
        return new Response("GITHUB_CLIENT_ID is not configured in Cloudflare Secrets.", { status: 400 });
      }
      const returnTo = url.searchParams.get("return_to") || url.origin;
      const state = btoa(JSON.stringify({ returnTo }));
      const redirectUri = `${WORKER_ORIGIN}/api/auth/github/callback`;

      const ghUrl = new URL("https://github.com/login/oauth/authorize");
      ghUrl.searchParams.set("client_id", clientId);
      ghUrl.searchParams.set("redirect_uri", redirectUri);
      ghUrl.searchParams.set("scope", "read:user user:email");
      ghUrl.searchParams.set("state", state);

      return Response.redirect(ghUrl.toString(), 302);
    }

    // 5. GITHUB OAUTH CALLBACK (GET /api/auth/github/callback)
    if (url.pathname === "/api/auth/github/callback" && request.method === "GET") {
      try {
        const code = url.searchParams.get("code");
        const stateRaw = url.searchParams.get("state");
        let returnTo = url.origin;
        if (stateRaw) {
          try {
            const parsedState = JSON.parse(atob(stateRaw));
            if (parsedState.returnTo) returnTo = parsedState.returnTo;
          } catch {}
        }

        const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
          method: "POST",
          headers: {
            "Accept": "application/json",
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            client_id: (env.GITHUB_CLIENT_ID || "").trim(),
            client_secret: (env.GITHUB_CLIENT_SECRET || "").trim(),
            code
          })
        });
        const tokenData = await tokenRes.json();
        if (!tokenData.access_token) {
          return new Response("GitHub login failed: " + JSON.stringify(tokenData), { status: 401 });
        }

        const ghHeaders = {
          "Authorization": `Bearer ${tokenData.access_token}`,
          "User-Agent": "Eco-Radar-App",
          "Accept": "application/vnd.github+json"
        };

        const profileRes = await fetch("https://api.github.com/user", { headers: ghHeaders });
        const profile = await profileRes.json();

        let email = (profile.email || "").toLowerCase();
        if (!email) {
          const emailsRes = await fetch("https://api.github.com/user/emails", { headers: ghHeaders });
          const emails = await emailsRes.json();
          if (Array.isArray(emails)) {
            const primary = emails.find((e) => e.primary && e.verified) || emails[0];
            if (primary?.email) email = primary.email.toLowerCase();
          }
        }
        if (!email) email = `${profile.login}@users.noreply.github.com`;

        let userId = env.ECO_USERS ? await env.ECO_USERS.get(`lookup:email:${email}`) : null;
        let userRecord = userId && env.ECO_USERS ? await env.ECO_USERS.get(`user:${userId}`, "json") : null;

        if (!userRecord) {
          userId = `usr_${crypto.randomUUID()}`;
          userRecord = {
            id: userId,
            name: profile.name || profile.login || "GitHub User",
            email,
            avatar: profile.avatar_url || "",
            provider: "github",
            language: "en",
            nodes: [],
            createdAt: new Date().toISOString()
          };
          if (env.ECO_USERS) {
            await env.ECO_USERS.put(`user:${userId}`, JSON.stringify(userRecord));
            await env.ECO_USERS.put(`lookup:email:${email}`, userId);
          }
        }

        const sessionToken = await createSessionToken(userRecord.id, env.GEMINI_API_KEY);
        const { salt: _s, passwordHash: _p, ...safeUser } = userRecord;

        const redirectUrl = new URL(returnTo);
        redirectUrl.searchParams.set("auth_token", sessionToken);
        redirectUrl.searchParams.set("auth_user", btoa(unescape(encodeURIComponent(JSON.stringify(safeUser)))));

        return Response.redirect(redirectUrl.toString(), 302);
      } catch (err) {
        return new Response("GitHub Auth Error: " + err.message, { status: 500 });
      }
    }

    // 6. SECURE GEMINI AI PROXY ROUTE (POST /api/gemini)
    if (url.pathname === "/api/gemini") {
      if (request.method !== "POST") {
        return jsonResponse({ status: "Gemini API Route Active!" }, 200, corsHeaders);
      }

      try {
        const body = await request.json();
        const apiKey = (env.GEMINI_API_KEY || "").trim();

        if (!apiKey) {
          return jsonResponse({ error: "GEMINI_API_KEY missing in Cloudflare Variables!" }, 500, corsHeaders);
        }

        const models = [
          "gemini-3.5-flash-lite",
          "gemini-2.5-flash",
          "gemini-2.5-flash-lite"
        ];
        let lastError = "";

        for (const model of models) {
          const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
          const res = await fetch(geminiUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              systemInstruction: body.systemInstruction,
              contents: body.contents
            })
          });

          if (res.ok) {
            const data = await res.json();
            return jsonResponse(data, 200, corsHeaders);
          }
          lastError = await res.text();
        }

        return jsonResponse({ error: "Gemini API error: " + lastError }, 502, corsHeaders);
      } catch (err) {
        return jsonResponse({ error: err.message }, 500, corsHeaders);
      }
    }

    // 7. SERVE STATIC FRONTEND (index.html)
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("ASSETS binding missing", { status: 500 });
  }
};
