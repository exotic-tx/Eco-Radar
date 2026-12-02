export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Handle CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type"
        }
      });
    }

    // Secure Gemini AI Proxy Route
    if (url.pathname === "/api/gemini") {
      if (request.method !== "POST") {
        return new Response(
          JSON.stringify({ status: "Gemini API Route Active!" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      try {
        const body = await request.json();
        const apiKey = (env.GEMINI_API_KEY || "").trim();

        if (!apiKey) {
          return new Response(
            JSON.stringify({ error: "GEMINI_API_KEY missing in Cloudflare Variables!" }),
            { status: 500, headers: { "Content-Type": "application/json" } }
          );
        }

        // Latest active Gemini models (2026)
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
            return new Response(JSON.stringify(data), {
              status: 200,
              headers: { "Content-Type": "application/json" }
            });
          }
          lastError = await res.text();
        }

        // Auto-discover any working generateContent model from your API key
        const listRes = await fetch(
          `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}`
        );
        if (listRes.ok) {
          const listData = await listRes.json();
          const candidates = (listData.models || []).filter(
            (m) =>
              Array.isArray(m.supportedGenerationMethods) &&
              m.supportedGenerationMethods.includes("generateContent") &&
              m.name &&
              (m.name.includes("flash") || m.name.includes("gemini"))
          );
          for (const candidate of candidates) {
            const retryRes = await fetch(
              `https://generativelanguage.googleapis.com/v1beta/${candidate.name}:generateContent?key=${encodeURIComponent(apiKey)}`,
              {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  systemInstruction: body.systemInstruction,
                  contents: body.contents
                })
              }
            );
            if (retryRes.ok) {
              const retryData = await retryRes.json();
              return new Response(JSON.stringify(retryData), {
                status: 200,
                headers: { "Content-Type": "application/json" }
              });
            }
          }
        }

        return new Response(JSON.stringify({ error: "Gemini API error: " + lastError }), {
          status: 502,
          headers: { "Content-Type": "application/json" }
        });
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), {
          status: 500,
          headers: { "Content-Type": "application/json" }
        });
      }
    }

    // Serve Eco Radar Website (index.html)
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("ASSETS binding missing", { status: 500 });
  }
};
