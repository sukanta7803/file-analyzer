/**
 * @file api/file-upload.js
 * @description Vercel Serverless Function — proxies file uploads to VirusTotal.
 *
 * Why this exists:
 *   VirusTotal's POST /api/v3/files endpoint does not include the
 *   Access-Control-Allow-Origin header for browser clients, so any direct
 *   fetch() from the browser is blocked by CORS policy. Running this
 *   server-side removes the restriction: server → VirusTotal has no CORS.
 *
 * The API key is stored as a Vercel environment variable (VT_API_KEY) and
 * is NEVER sent to the browser.
 *
 * Body size limits (Vercel):
 *   Hobby plan  : ~4.5 MB max request body
 *   Pro plan    : ~100 MB max request body
 * VirusTotal limit: 32 MB for this endpoint.
 */

// Disable Vercel's built-in body parser so we can read the raw binary body
// and forward the multipart/form-data (including its boundary) intact.
module.exports.config = {
  api: {
    bodyParser: false,
  },
};

module.exports = async function handler(req, res) {
  // Allow the browser to make cross-origin requests to this Vercel function.
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  // Respond to CORS preflight (OPTIONS) requests immediately.
  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({ error: { code: "METHOD_NOT_ALLOWED" } });
  }

  // Validate that the API key environment variable has been configured.
  const apiKey = process.env.VT_API_KEY;
  if (!apiKey) {
    console.error("VT_API_KEY environment variable is not set.");
    return res.status(500).json({
      error: { code: "VT_API_KEY is not configured on the server. Add it in Vercel → Settings → Environment Variables." },
    });
  }

  try {
    // Collect all chunks of the incoming multipart request body into a Buffer.
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    const rawBody = Buffer.concat(chunks);

    // Forward the request to VirusTotal, injecting the API key server-side.
    // We must preserve the original Content-Type header because it contains
    // the multipart boundary that VirusTotal needs to parse the file.
    const vtResponse = await fetch("https://www.virustotal.com/api/v3/files", {
      method: "POST",
      headers: {
        "x-apikey": apiKey,
        "content-type": req.headers["content-type"],
      },
      body: rawBody,
    });

    const data = await vtResponse.json();
    return res.status(vtResponse.status).json(data);

  } catch (error) {
    console.error("File upload proxy error:", error);
    return res.status(500).json({
      error: { code: "PROXY_ERROR: " + error.message },
    });
  }
};
