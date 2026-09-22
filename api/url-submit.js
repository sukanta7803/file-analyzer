/**
 * @file api/url-submit.js
 * @description Vercel Serverless Function — proxies POST /api/v3/urls
 *              to submit a URL to VirusTotal for scanning.
 *
 * Usage: POST /api/url-submit  (body: application/x-www-form-urlencoded, url=<url>)
 */

// Disable body parser to read the raw urlencoded body and forward it intact.
module.exports.config = {
  api: {
    bodyParser: false,
  },
};

module.exports = async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }

  if (req.method !== "POST") {
    return res.status(405).json({ error: { code: "METHOD_NOT_ALLOWED" } });
  }

  const apiKey = process.env.VT_API_KEY;
  if (!apiKey) {
    console.error("VT_API_KEY environment variable is not set.");
    return res.status(500).json({
      error: { code: "VT_API_KEY is not configured on the server." },
    });
  }

  try {
    // Read the raw urlencoded body (url=https%3A%2F%2F...)
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    const rawBody = Buffer.concat(chunks);

    const vtResponse = await fetch("https://www.virustotal.com/api/v3/urls", {
      method: "POST",
      headers: {
        accept: "application/json",
        "x-apikey": apiKey,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: rawBody,
    });

    const data = await vtResponse.json();
    return res.status(vtResponse.status).json(data);

  } catch (error) {
    console.error("URL submit proxy error:", error);
    return res.status(500).json({
      error: { code: "PROXY_ERROR: " + error.message },
    });
  }
};
