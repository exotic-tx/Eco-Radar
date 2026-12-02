const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...CORS_HEADERS
    }
  });
}

function normalizeEmail(raw) {
  return String(raw || "").trim().toLowerCase();
}

function normalizeMobile(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  if (digits.length === 12 && digits.startsWith("91")) return digits.slice(2);
  return digits;
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function base64UrlEncode(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(b64url) {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

function generateSalt() {
  const arr = new Uint8Array(16);
  crypto.getRandomValues(arr);
  return bytesToHex(arr);
}

async function hashPassword(password, salt) {
  const data = new TextEncoder().encode(`${salt}:${password}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) {
    mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return mismatch === 0;
}

async function getHmacKey(secret) {
  const rawSecret = secret || "eco-radar-kv-session-signing-secret-v1";
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(rawSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createSessionToken(user, secret) {
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64UrlEncode(
    JSON.stringify({
      sub: user.id,
      email: user.email || "",
      mobile: user.mobile || "",
      provider: user.provider || "Password",
      exp: Date.now() + 30 * 24 * 60 * 60 * 1000
    })
  );
  const unsigned = `${header}.${payload}`;
  const key = await getHmacKey(secret);
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(unsigned));
  const signature = base64UrlEncode(String.fromCharCode(...new Uint8Array(sigBuf)));
  return `${unsigned}.${signature}`;
}

async function verifySessionToken(token, secret) {
  try {
    if (!token || typeof token !== "string") return null;
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [header, payloadB64, sigB64] = parts;
    const unsigned = `${header}.${payloadB64}`;
    const key = await getHmacKey(secret);
    const sigStr = base64UrlDecode(sigB64);
    const sigBytes = new Uint8Array(sigStr.length);
    for (let i = 0; i < sigStr.length; i++) {
      sigBytes[i] = sigStr.charCodeAt(i);
    }
    const valid = await crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(unsigned));
    if (!valid) return null;
    const payload = JSON.parse(base64UrlDecode(payloadB64));
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch (e) {
    return null;
  }
}

function sanitizePublicUser(user) {
  return {
    id: user.id,
    name: user.name || "Operator",
    email: user.email || "",
    mobile: user.mobile || "",
    provider: user.provider || "Password",
    avatar: user.avatar || "",
    lang: user.lang || "en",
    nodes: Array.isArray(user.nodes) && user.nodes.length ? user.nodes : ["ER-NODE-101", "ER-NODE-102"]
  };
}

async function upsertOAuthUser(env, { provider, email, name, avatar, lang }) {
  const cleanEmail = normalizeEmail(email);
  if (!cleanEmail) {
    throw new Error(`No verified email returned by ${provider}.`);
  }

  let userId = await env.ECO_USERS.get(`email:${cleanEmail}`);
  let userRecord = userId ? await env.ECO_USERS.get(`user:${userId}`, "json") : null;

  if (!userRecord) {
    userId = "usr_" + crypto.randomUUID().replace(/-/g, "").slice(0, 16);
    userRecord = {
      id: userId,
      name: name || cleanEmail.split("@")[0],
      email: cleanEmail,
      mobile: "",
      passwordHash: "",
      salt: "",
      provider,
      avatar: avatar || "",
      lang: lang || "en",
      nodes: ["ER-NODE-101", "ER-NODE-102"],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
  } else {
    userRecord.name = name || userRecord.name;
    userRecord.avatar = avatar || userRecord.avatar;
    userRecord.provider = provider;
    if (lang) userRecord.lang = lang;
    userRecord.updatedAt = new Date().toISOString();
  }

  await env.ECO_USERS.put(`user:${userId}`, JSON.stringify(userRecord));
  await env.ECO_USERS.put(`email:${cleanEmail}`, userId);
  if (userRecord.mobile) {
    await env.ECO_USERS.put(`mobile:${userRecord.mobile}`, userId);
  }

  return userRecord;
}

function buildOAuthRedirectResponse(returnOrigin, token, errorMsg) {
  const safeOrigin = returnOrigin && returnOrigin.startsWith("http") ? returnOrigin : "/";
  const target = new URL(safeOrigin);
  if (token) {
    target.searchParams.set("eco_auth_token", token);
  } else if (errorMsg) {
    target.searchParams.set("eco_auth_error", errorMsg);
  }
  return Response.redirect(target.toString(), 302);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Handle CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    // =========================================================================
    // 1. PUBLIC OAUTH CLIENT CONFIGURATION ENDPOINT
    // =========================================================================
    if (url.pathname === "/api/auth/config" && request.method === "GET") {
      return jsonResponse({
        googleClientId: env.GOOGLE_CLIENT_ID || "",
        providers: {
          google: Boolean(env.GOOGLE_CLIENT_ID),
          github: Boolean(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET),
          microsoft: Boolean(env.MICROSOFT_CLIENT_ID && env.MICROSOFT_CLIENT_SECRET),
          apple: Boolean(env.APPLE_CLIENT_ID)
        }
      });
    }

    // =========================================================================
    // 2. PASSWORD SIGN-UP, STRICT LOGIN, SESSION RESTORE & PROFILE SYNC
    // =========================================================================
    if (url.pathname === "/api/account" && request.method === "POST") {
      if (!env.ECO_USERS) {
        return jsonResponse(
          { error: "Cloudflare KV binding ECO_USERS is not configured yet." },
          500
        );
      }

      try {
        const body = await request.json();
        const action = body.action;

        // --- ACTION: SIGNUP ---
        if (action === "signup") {
          const name = String(body.name || "").trim();
          const mobile = normalizeMobile(body.mobile);
          const email = normalizeEmail(body.email);
          const password = String(body.password || "");
          const lang = String(body.lang || "en");

          if (!name) {
            return jsonResponse({ error: "Full name is required." }, 400);
          }
          if (mobile.length !== 10) {
            return jsonResponse({ error: "Please enter a valid 10-digit mobile number." }, 400);
          }
          if (!email || !email.includes("@")) {
            return jsonResponse({ error: "Please enter a valid email address." }, 400);
          }
          if (password.length < 8) {
            return jsonResponse({ error: "Password must be at least 8 characters long." }, 400);
          }

          // Duplicate Account Check in Cloudflare KV (ECO_USERS)
          const existingByMobile = await env.ECO_USERS.get(`mobile:${mobile}`);
          const existingByEmail = await env.ECO_USERS.get(`email:${email}`);
          if (existingByMobile || existingByEmail) {
            return jsonResponse(
              { error: "This mobile number or email is already registered. Please Login." },
              409
            );
          }

          const salt = generateSalt();
          const passwordHash = await hashPassword(password, salt);
          const userId = "usr_" + crypto.randomUUID().replace(/-/g, "").slice(0, 16);

          const userRecord = {
            id: userId,
            name,
            email,
            mobile,
            passwordHash,
            salt,
            provider: "Password",
            avatar: "",
            lang,
            nodes: ["ER-NODE-101", "ER-NODE-102"],
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          };

          await env.ECO_USERS.put(`user:${userId}`, JSON.stringify(userRecord));
          await env.ECO_USERS.put(`email:${email}`, userId);
          await env.ECO_USERS.put(`mobile:${mobile}`, userId);

          const token = await createSessionToken(userRecord, env.SESSION_SECRET);
          return jsonResponse({
            ok: true,
            token,
            user: sanitizePublicUser(userRecord)
          });
        }

        // --- ACTION: LOGIN ---
        if (action === "login") {
          const rawIdentifier = String(body.identifier || "").trim();
          const password = String(body.password || "");

          if (!rawIdentifier || !password) {
            return jsonResponse({ error: "Incorrect password or account not found." }, 401);
          }

          let userId = null;
          if (rawIdentifier.includes("@")) {
            userId = await env.ECO_USERS.get(`email:${normalizeEmail(rawIdentifier)}`);
          } else {
            const cleanMob = normalizeMobile(rawIdentifier);
            if (cleanMob.length === 10) {
              userId = await env.ECO_USERS.get(`mobile:${cleanMob}`);
            }
          }

          if (!userId) {
            return jsonResponse({ error: "Incorrect password or account not found." }, 401);
          }

          const userRecord = await env.ECO_USERS.get(`user:${userId}`, "json");
          if (!userRecord || !userRecord.passwordHash || !userRecord.salt) {
            return jsonResponse(
              {
                error: userRecord
                  ? `This account uses ${userRecord.provider} Sign-In. Please continue with ${userRecord.provider}.`
                  : "Incorrect password or account not found."
              },
              401
            );
          }

          const computedHash = await hashPassword(password, userRecord.salt);
          if (!timingSafeEqual(computedHash, userRecord.passwordHash)) {
            return jsonResponse({ error: "Incorrect password or account not found." }, 401);
          }

          const token = await createSessionToken(userRecord, env.SESSION_SECRET);
          return jsonResponse({
            ok: true,
            token,
            user: sanitizePublicUser(userRecord)
          });
        }

        // --- ACTION: SESSION AUTO-LOGIN VERIFICATION ---
        if (action === "session") {
          const token = String(body.token || "");
          const claims = await verifySessionToken(token, env.SESSION_SECRET);
          if (!claims || !claims.sub) {
            return jsonResponse({ error: "Session expired. Please sign in again." }, 401);
          }

          const userRecord = await env.ECO_USERS.get(`user:${claims.sub}`, "json");
          if (!userRecord) {
            return jsonResponse({ error: "Account not found." }, 404);
          }

          return jsonResponse({
            ok: true,
            token,
            user: sanitizePublicUser(userRecord)
          });
        }

        // --- ACTION: SAVE LINKED NODES & LANGUAGE PREFERENCE ---
        if (action === "update_prefs") {
          const token = String(body.token || "");
          const claims = await verifySessionToken(token, env.SESSION_SECRET);
          if (!claims || !claims.sub) {
            return jsonResponse({ error: "Unauthorized" }, 401);
          }

          const userRecord = await env.ECO_USERS.get(`user:${claims.sub}`, "json");
          if (!userRecord) {
            return jsonResponse({ error: "Account not found" }, 404);
          }

          if (Array.isArray(body.nodes) && body.nodes.length > 0) {
            userRecord.nodes = Array.from(new Set(body.nodes.map((n) => String(n).trim().toUpperCase())));
          }
          if (body.lang) {
            userRecord.lang = String(body.lang);
          }
          userRecord.updatedAt = new Date().toISOString();
          await env.ECO_USERS.put(`user:${claims.sub}`, JSON.stringify(userRecord));

          return jsonResponse({ ok: true, user: sanitizePublicUser(userRecord) });
        }

        return jsonResponse({ error: "Invalid account action." }, 400);
      } catch (err) {
        return jsonResponse({ error: err.message || "Account request failed." }, 500);
      }
    }

    // =========================================================================
    // 3. REAL GOOGLE IDENTITY SERVICES (GIS) ID TOKEN VERIFICATION
    // =========================================================================
    if (url.pathname === "/api/auth/google" && request.method === "POST") {
      if (!env.ECO_USERS) {
        return jsonResponse({ error: "Cloudflare KV binding ECO_USERS is not configured." }, 500);
      }
      if (!env.GOOGLE_CLIENT_ID) {
        return jsonResponse({ error: "GOOGLE_CLIENT_ID is not configured in Cloudflare Secrets." }, 500);
      }

      try {
        const body = await request.json();
        const credential = String(body.credential || "");
        const lang = String(body.lang || "en");

        if (!credential) {
          return jsonResponse({ error: "Missing Google ID token credential." }, 400);
        }

        // Verify Google ID token with Google's tokeninfo endpoint
        const verifyRes = await fetch(
          `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`
        );
        const tokenInfo = await verifyRes.json();

        if (!verifyRes.ok || tokenInfo.aud !== env.GOOGLE_CLIENT_ID) {
          return jsonResponse({ error: "Google token verification failed or Client ID mismatch." }, 401);
        }

        const userRecord = await upsertOAuthUser(env, {
          provider: "Google",
          email: tokenInfo.email,
          name: tokenInfo.name || tokenInfo.given_name || tokenInfo.email.split("@")[0],
          avatar: tokenInfo.picture || "",
          lang
        });

        const token = await createSessionToken(userRecord, env.SESSION_SECRET);
        return jsonResponse({
          ok: true,
          token,
          user: sanitizePublicUser(userRecord)
        });
      } catch (err) {
        return jsonResponse({ error: err.message || "Google sign-in error." }, 500);
      }
    }

    // =========================================================================
    // 4. REAL OAUTH 2.0 START ROUTES (/api/auth/:provider)
    //    Supports: google (redirect fallback), github, microsoft, apple
    // =========================================================================
    const authStartMatch = url.pathname.match(/^\/api\/auth\/(google|github|microsoft|apple)$/);
    if (authStartMatch && request.method === "GET") {
      const provider = authStartMatch[1];
      const returnOrigin = url.searchParams.get("origin") || url.origin;
      const lang = url.searchParams.get("lang") || "en";
      const callbackUrl = `${url.origin}/api/auth/${provider}/callback`;

      const statePayload = base64UrlEncode(
        JSON.stringify({
          provider,
          origin: returnOrigin,
          lang,
          nonce: crypto.randomUUID()
        })
      );

      if (provider === "google") {
        if (!env.GOOGLE_CLIENT_ID) {
          return buildOAuthRedirectResponse(returnOrigin, null, "GOOGLE_CLIENT_ID is not configured in Cloudflare Secrets.");
        }
        const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
        authUrl.searchParams.set("client_id", env.GOOGLE_CLIENT_ID);
        authUrl.searchParams.set("redirect_uri", callbackUrl);
        authUrl.searchParams.set("response_type", "code");
        authUrl.searchParams.set("scope", "openid email profile");
        authUrl.searchParams.set("prompt", "select_account");
        authUrl.searchParams.set("state", statePayload);
        return Response.redirect(authUrl.toString(), 302);
      }

      if (provider === "github") {
        if (!env.GITHUB_CLIENT_ID) {
          return buildOAuthRedirectResponse(returnOrigin, null, "GITHUB_CLIENT_ID is not configured in Cloudflare Secrets.");
        }
        const authUrl = new URL("https://github.com/login/oauth/authorize");
        authUrl.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
        authUrl.searchParams.set("redirect_uri", callbackUrl);
        authUrl.searchParams.set("scope", "read:user user:email");
        authUrl.searchParams.set("state", statePayload);
        return Response.redirect(authUrl.toString(), 302);
      }

      if (provider === "microsoft") {
        if (!env.MICROSOFT_CLIENT_ID) {
          return buildOAuthRedirectResponse(returnOrigin, null, "MICROSOFT_CLIENT_ID is not configured in Cloudflare Secrets.");
        }
        const authUrl = new URL("https://login.microsoftonline.com/common/oauth2/v2.0/authorize");
        authUrl.searchParams.set("client_id", env.MICROSOFT_CLIENT_ID);
        authUrl.searchParams.set("redirect_uri", callbackUrl);
        authUrl.searchParams.set("response_type", "code");
        authUrl.searchParams.set("response_mode", "query");
        authUrl.searchParams.set("scope", "openid profile email User.Read");
        authUrl.searchParams.set("prompt", "select_account");
        authUrl.searchParams.set("state", statePayload);
        return Response.redirect(authUrl.toString(), 302);
      }

      if (provider === "apple") {
        if (!env.APPLE_CLIENT_ID) {
          return buildOAuthRedirectResponse(returnOrigin, null, "APPLE_CLIENT_ID is not configured in Cloudflare Secrets.");
        }
        const authUrl = new URL("https://appleid.apple.com/auth/authorize");
        authUrl.searchParams.set("client_id", env.APPLE_CLIENT_ID);
        authUrl.searchParams.set("redirect_uri", callbackUrl);
        authUrl.searchParams.set("response_type", "code id_token");
        authUrl.searchParams.set("response_mode", "form_post");
        authUrl.searchParams.set("scope", "name email");
        authUrl.searchParams.set("state", statePayload);
        return Response.redirect(authUrl.toString(), 302);
      }
    }

    // =========================================================================
    // 5. REAL OAUTH 2.0 CALLBACK ROUTES (/api/auth/:provider/callback)
    // =========================================================================
    const authCallbackMatch = url.pathname.match(/^\/api\/auth\/(google|github|microsoft|apple)\/callback$/);
    if (authCallbackMatch && (request.method === "GET" || request.method === "POST")) {
      const provider = authCallbackMatch[1];
      let code = url.searchParams.get("code") || "";
      let stateRaw = url.searchParams.get("state") || "";
      let idTokenRaw = url.searchParams.get("id_token") || "";
      let appleUserJson = "";
      let oauthErr = url.searchParams.get("error_description") || url.searchParams.get("error") || "";

      if (request.method === "POST") {
        const formData = await request.formData();
        code = String(formData.get("code") || code);
        stateRaw = String(formData.get("state") || stateRaw);
        idTokenRaw = String(formData.get("id_token") || idTokenRaw);
        appleUserJson = String(formData.get("user") || "");
        oauthErr = String(formData.get("error") || oauthErr);
      }

      let decodedState = { origin: url.origin, lang: "en" };
      try {
        if (stateRaw) decodedState = JSON.parse(base64UrlDecode(stateRaw));
      } catch (e) {}

      if (oauthErr) {
        return buildOAuthRedirectResponse(decodedState.origin, null, `${provider} sign-in cancelled: ${oauthErr}`);
      }

      if (!env.ECO_USERS) {
        return buildOAuthRedirectResponse(decodedState.origin, null, "Cloudflare KV binding ECO_USERS is not configured.");
      }

      const callbackUrl = `${url.origin}/api/auth/${provider}/callback`;

      try {
        // --- GOOGLE OAUTH CALLBACK ---
        if (provider === "google") {
          if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
            throw new Error("GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET missing in Cloudflare Secrets.");
          }
          const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              code,
              client_id: env.GOOGLE_CLIENT_ID,
              client_secret: env.GOOGLE_CLIENT_SECRET,
              redirect_uri: callbackUrl,
              grant_type: "authorization_code"
            })
          });
          const tokenData = await tokenRes.json();
          if (!tokenRes.ok || !tokenData.access_token) {
            throw new Error(tokenData.error_description || "Google token exchange failed.");
          }

          const profileRes = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
            headers: { Authorization: `Bearer ${tokenData.access_token}` }
          });
          const profile = await profileRes.json();

          const userRecord = await upsertOAuthUser(env, {
            provider: "Google",
            email: profile.email,
            name: profile.name,
            avatar: profile.picture || "",
            lang: decodedState.lang
          });
          const sessionToken = await createSessionToken(userRecord, env.SESSION_SECRET);
          return buildOAuthRedirectResponse(decodedState.origin, sessionToken, null);
        }

        // --- GITHUB OAUTH CALLBACK ---
        if (provider === "github") {
          if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) {
            throw new Error("GITHUB_CLIENT_ID or GITHUB_CLIENT_SECRET missing in Cloudflare Secrets.");
          }
          const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
            method: "POST",
            headers: {
              Accept: "application/json",
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              client_id: env.GITHUB_CLIENT_ID,
              client_secret: env.GITHUB_CLIENT_SECRET,
              code,
              redirect_uri: callbackUrl
            })
          });
          const tokenData = await tokenRes.json();
          if (!tokenRes.ok || !tokenData.access_token) {
            throw new Error(tokenData.error_description || "GitHub token exchange failed.");
          }

          const ghHeaders = {
            Authorization: `Bearer ${tokenData.access_token}`,
            "User-Agent": "Eco-Radar-App",
            Accept: "application/vnd.github+json"
          };

          const userRes = await fetch("https://api.github.com/user", { headers: ghHeaders });
          const ghUser = await userRes.json();

          let primaryEmail = ghUser.email;
          if (!primaryEmail) {
            const emailsRes = await fetch("https://api.github.com/user/emails", { headers: ghHeaders });
            if (emailsRes.ok) {
              const emailsList = await emailsRes.json();
              const found = emailsList.find((e) => e.primary && e.verified) || emailsList.find((e) => e.verified) || emailsList[0];
              if (found) primaryEmail = found.email;
            }
          }

          const userRecord = await upsertOAuthUser(env, {
            provider: "GitHub",
            email: primaryEmail || `${ghUser.login}@users.noreply.github.com`,
            name: ghUser.name || ghUser.login,
            avatar: ghUser.avatar_url || "",
            lang: decodedState.lang
          });
          const sessionToken = await createSessionToken(userRecord, env.SESSION_SECRET);
          return buildOAuthRedirectResponse(decodedState.origin, sessionToken, null);
        }

        // --- MICROSOFT OAUTH CALLBACK ---
        if (provider === "microsoft") {
          if (!env.MICROSOFT_CLIENT_ID || !env.MICROSOFT_CLIENT_SECRET) {
            throw new Error("MICROSOFT_CLIENT_ID or MICROSOFT_CLIENT_SECRET missing in Cloudflare Secrets.");
          }
          const tokenRes = await fetch("https://login.microsoftonline.com/common/oauth2/v2.0/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              client_id: env.MICROSOFT_CLIENT_ID,
              client_secret: env.MICROSOFT_CLIENT_SECRET,
              code,
              redirect_uri: callbackUrl,
              grant_type: "authorization_code",
              scope: "openid profile email User.Read"
            })
          });
          const tokenData = await tokenRes.json();
          if (!tokenRes.ok || !tokenData.access_token) {
            throw new Error(tokenData.error_description || "Microsoft token exchange failed.");
          }

          const meRes = await fetch("https://graph.microsoft.com/v1.0/me", {
            headers: { Authorization: `Bearer ${tokenData.access_token}` }
          });
          const msUser = await meRes.json();
          const msEmail = msUser.mail || msUser.userPrincipalName;

          const userRecord = await upsertOAuthUser(env, {
            provider: "Microsoft",
            email: msEmail,
            name: msUser.displayName || msEmail.split("@")[0],
            avatar: "",
            lang: decodedState.lang
          });
          const sessionToken = await createSessionToken(userRecord, env.SESSION_SECRET);
          return buildOAuthRedirectResponse(decodedState.origin, sessionToken, null);
        }

        // --- APPLE SIGN-IN CALLBACK ---
        if (provider === "apple") {
          if (!idTokenRaw) {
            throw new Error("Apple Sign-In did not return an identity token.");
          }
          const parts = idTokenRaw.split(".");
          if (parts.length !== 3) {
            throw new Error("Invalid Apple identity token format.");
          }
          const claims = JSON.parse(base64UrlDecode(parts[1]));
          if (env.APPLE_CLIENT_ID && claims.aud !== env.APPLE_CLIENT_ID) {
            throw new Error("Apple Client ID audience mismatch.");
          }

          let fullName = "";
          if (appleUserJson) {
            try {
              const parsedAppleUser = JSON.parse(appleUserJson);
              const fn = parsedAppleUser?.name?.firstName || "";
              const ln = parsedAppleUser?.name?.lastName || "";
              fullName = `${fn} ${ln}`.trim();
            } catch (e) {}
          }

          const appleEmail = claims.email || `${claims.sub}@privaterelay.appleid.com`;
          const userRecord = await upsertOAuthUser(env, {
            provider: "Apple",
            email: appleEmail,
            name: fullName || appleEmail.split("@")[0],
            avatar: "",
            lang: decodedState.lang
          });
          const sessionToken = await createSessionToken(userRecord, env.SESSION_SECRET);
          return buildOAuthRedirectResponse(decodedState.origin, sessionToken, null);
        }
      } catch (err) {
        return buildOAuthRedirectResponse(decodedState.origin, null, err.message || `${provider} OAuth failed.`);
      }
    }

    // =========================================================================
    // 6. SECURE GEMINI AI PROXY ROUTE (/api/gemini)
    // =========================================================================
    if (url.pathname === "/api/gemini" && request.method === "POST") {
      try {
        const body = await request.json();
        const apiKey = env.GEMINI_API_KEY;

        if (!apiKey) {
          return jsonResponse({ error: "GEMINI_API_KEY not set in Cloudflare Variables" }, 500);
        }

        const models = ["gemini-2.5-flash", "gemini-2.0-flash"];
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
            return jsonResponse(data, 200);
          }
        }

        return jsonResponse({ error: "Gemini upstream failed" }, 502);
      } catch (err) {
        return jsonResponse({ error: err.message }, 500);
      }
    }

    // =========================================================================
    // 7. SERVE ECO RADAR STATIC WEBSITE ASSETS (index.html)
    // =========================================================================
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response("Eco Radar Worker Online", { status: 200 });
  }
};
