/**
 * @file api/file-report.js
 * @description Vercel Serverless Function — proxies GET /api/v3/files/{hash}
 *              to VirusTotal to fetch a file's analysis report.
 *
 * Usage: GET /api/file-report?hash=<sha256hex>
 */

module.exports = async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");

  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }

  if (req.method !== "GET") {
    return res.status(405).json({ error: { code: "METHOD_NOT_ALLOWED" } });
  }

  const { hash } = req.query;
  if (!hash) {
    return res.status(400).json({ error: { code: "Missing 'hash' query parameter." } });
  }

  const apiKey = process.env.VT_API_KEY;
  if (!apiKey) {
    console.error("VT_API_KEY environment variable is not set.");
    return res.status(500).json({
      error: { code: "VT_API_KEY is not configured on the server." },
    });
  }

  try {
    const vtResponse = await fetch(`https://www.virustotal.com/api/v3/files/${hash}`, {
      method: "GET",
      headers: {
        accept: "application/json",
        "x-apikey": apiKey,
      },
    });

    const data = await vtResponse.json();
    return res.status(vtResponse.status).json(data);

  } catch (error) {
    console.error("File report proxy error:", error);
    return res.status(500).json({
      error: { code: "PROXY_ERROR: " + error.message },
    });
  }
};
