/**
 * @file js/file_checker.js
 * @description Handles file upload, SHA-256 hash computation, and
 *              VirusTotal scan report rendering for the File Checker page.
 *
 * All VirusTotal API calls go through Vercel serverless proxy routes (/api/*)
 * so the API key never reaches the browser and CORS is not an issue.
 *
 * Flow:
 *  1. User selects a file.
 *  2. SHA-256 hash is computed locally via WebCrypto (no network needed).
 *  3. File is uploaded via POST /api/file-upload (→ proxied to VT /files).
 *  4. Analysis report is fetched via GET /api/file-report?hash=<sha256>.
 *  5. Results are rendered as a pie chart + engine-by-engine grid.
 */

// ── File Size Limit ───────────────────────────────────────────────────────────

/**
 * VirusTotal's standard file upload endpoint accepts up to 32 MB.
 * (The larger-file endpoint is not proxied here — most scan targets are small.)
 *
 * Note: Vercel Hobby plan limits request bodies to ~4.5 MB.
 *       Vercel Pro plan limits request bodies to ~100 MB.
 */
const MAX_FILE_SIZE = 33_554_432; // 32 MB in bytes

// ── Event Listener ────────────────────────────────────────────────────────────

// Single listener kicks off the complete flow when the user picks a file.
// Hash computation is done inside mainfun (awaited first) to prevent the race
// condition that previously caused "Failed to fetch" on /files/undefined.
document.getElementById("fileInput").addEventListener("change", mainfun);

// ── SHA-256 Hash Computation ──────────────────────────────────────────────────

/**
 * Computes the SHA-256 hash of a File object using the browser's WebCrypto API.
 * This runs entirely locally — no network call is made.
 *
 * @param {File} file - The file to hash.
 * @returns {Promise<string>} Resolves to the lowercase hex SHA-256 digest.
 */
async function sha256(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();

    reader.onload = function (event) {
      const buffer = new Uint8Array(event.target.result);

      // WebCrypto SubtleCrypto produces a raw ArrayBuffer digest
      crypto.subtle
        .digest("SHA-256", buffer)
        .then((hashBuffer) => {
          // Convert each byte to a 2-digit hex string and join them
          const hashHex = Array.from(new Uint8Array(hashBuffer))
            .map((byte) => byte.toString(16).padStart(2, "0"))
            .join("");
          resolve(hashHex);
        })
        .catch(reject);
    };

    reader.onerror = () => reject(new Error("File could not be read."));

    // Read as binary so WebCrypto can digest it
    reader.readAsArrayBuffer(file);
  });
}

// ── VirusTotal Proxy Calls ────────────────────────────────────────────────────

/**
 * Uploads a file (≤ 32 MB) to VirusTotal via the Vercel proxy.
 * The proxy adds the API key server-side and forwards the multipart body.
 *
 * @param {FormData} formData - FormData with the file appended under "file".
 * @returns {Promise<void>}
 * @throws {Error} If the proxy or VirusTotal returns an error.
 */
async function uploadFile(formData) {
  // Do NOT set Content-Type manually — the browser must set it so it includes
  // the multipart boundary string that the server needs to parse the body.
  const response = await fetch("/api/file-upload", {
    method: "POST",
    body: formData,
  });

  const data = await response.json();

  if (Object.prototype.hasOwnProperty.call(data, "error")) {
    throw new Error(data.error.code || data.error.message || "Upload failed");
  }
}

/**
 * Fetches the VirusTotal analysis report for a file identified by its SHA-256 hash.
 * The proxy adds the API key server-side.
 *
 * @param {string} hash - Lowercase hex SHA-256 digest of the file.
 * @returns {Promise<object>} Resolves to the full VirusTotal API response object.
 * @throws {Error} If the proxy or VirusTotal returns an error.
 */
async function fetchFileReport(hash) {
  const response = await fetch(`/api/file-report?hash=${hash}`, {
    method: "GET",
    headers: { accept: "application/json" },
  });

  const data = await response.json();

  if (Object.prototype.hasOwnProperty.call(data, "error")) {
    throw new Error(data.error.code || data.error.message || "Report fetch failed");
  }

  return data;
}

// ── SVG Icon Helper ───────────────────────────────────────────────────────────

/**
 * Returns an SVG icon string for a given VirusTotal analysis category.
 *
 * @param {string} category - "harmless" | "undetected" | "malicious" |
 *                            "suspicious" | "timeout" | "confirmed-timeout" |
 *                            "failure" | (anything else → eye icon)
 * @returns {string} SVG HTML string.
 */
function getCategoryIcon(category) {
  // ✔ Clean / safe
  if (category === "harmless" || category === "undetected") {
    return `<svg class="tick" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor">
      <path d="m10.6 16.153 6.583-6.582-.994-.993-5.588 5.588-2.81-2.81-.993.994 3.803 3.803Zm1.402 5.145a9.05 9.05 0 0 1-3.626-.733 9.395 9.395 0 0 1-2.954-1.99 9.407 9.407 0 0 1-1.988-2.951 9.034 9.034 0 0 1-.732-3.622 9.05 9.05 0 0 1 .733-3.626 9.394 9.394 0 0 1 1.99-2.954 9.406 9.406 0 0 1 2.951-1.988 9.034 9.034 0 0 1 3.622-.732 9.05 9.05 0 0 1 3.626.733 9.394 9.394 0 0 1 2.954 1.99 9.406 9.406 0 0 1 1.988 2.951 9.034 9.034 0 0 1 .732 3.622 9.05 9.05 0 0 1-.733 3.626 9.394 9.394 0 0 1-1.99 2.954 9.405 9.405 0 0 1-2.951 1.988 9.033 9.033 0 0 1-3.622.732ZM12 19.9c2.198 0 4.064-.767 5.598-2.3 1.534-1.534 2.301-3.4 2.301-5.599 0-2.198-.767-4.064-2.3-5.598C16.064 4.868 14.198 4.1 12 4.1c-2.198 0-4.064.767-5.598 2.3C4.868 7.936 4.1 9.802 4.1 12c0 2.198.767 4.064 2.3 5.598C7.936 19.132 9.802 19.9 12 19.9Z"/>
    </svg>`;
  }

  // ✖ Threat detected
  if (category === "malicious" || category === "suspicious") {
    return `<svg class="cross" xmlns="http://www.w3.org/2000/svg" width="1em" height="1em" viewBox="0 0 24 24" fill="currentColor">
      <path d="M11.997 16.63c.22 0 .404-.073.55-.217a.738.738 0 0 0 .22-.548.751.751 0 0 0-.217-.55.738.738 0 0 0-.547-.22.751.751 0 0 0-.55.217.737.737 0 0 0-.22.548.75.75 0 0 0 .764.77Zm-.686-3.553h1.399v-5.92h-1.4v5.92Zm.691 8.221a9.05 9.05 0 0 1-3.626-.733 9.395 9.395 0 0 1-2.954-1.99 9.407 9.407 0 0 1-1.988-2.951 9.034 9.034 0 0 1-.732-3.622 9.05 9.05 0 0 1 .733-3.626 9.394 9.394 0 0 1 1.99-2.954 9.406 9.406 0 0 1 2.951-1.988 9.034 9.034 0 0 1 3.622-.732 9.05 9.05 0 0 1 3.626.733 9.394 9.394 0 0 1 2.954 1.99 9.406 9.406 0 0 1 1.988 2.951 9.034 9.034 0 0 1 .732 3.622 9.05 9.05 0 0 1-.733 3.626 9.394 9.394 0 0 1-1.99 2.954 9.405 9.405 0 0 1-2.951 1.988 9.033 9.033 0 0 1-3.622.732ZM12 19.9c2.198 0 4.064-.767 5.598-2.3 1.534-1.534 2.301-3.4 2.301-5.599 0-2.198-.767-4.064-2.3-5.598C16.064 4.868 14.198 4.1 12 4.1c-2.198 0-4.064.767-5.598 2.3C4.868 7.936 4.1 9.802 4.1 12c0 2.198.767 4.064 2.3 5.598C7.936 19.132 9.802 19.9 12 19.9Z"/>
    </svg>`;
  }

  // ⏱ Timed out
  if (category === "timeout" || category === "confirmed-timeout") {
    return `<svg class="clock" xmlns="http://www.w3.org/2000/svg" width="24" height="24" fill="none" viewBox="0 0 24 24">
      <path stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4l3 3m6-3a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z"/>
    </svg>`;
  }

  // ✖ Engine failure
  if (category === "failure") {
    return `<svg class="fail" xmlns="http://www.w3.org/2000/svg" width="24" height="24" fill="currentColor" viewBox="0 0 24 24">
      <path fill-rule="evenodd" d="M2 12C2 6.477 6.477 2 12 2s10 4.477 10 10-4.477 10-10 10S2 17.523 2 12Zm7.707-3.707a1 1 0 0 0-1.414 1.414L10.586 12l-2.293 2.293a1 1 0 1 0 1.414 1.414L12 13.414l2.293 2.293a1 1 0 0 0 1.414-1.414L13.414 12l2.293-2.293a1 1 0 0 0-1.414-1.414L12 10.586 9.707 8.293Z" clip-rule="evenodd"/>
    </svg>`;
  }

  // 👁 Type unsupported or unknown
  return `<svg class="eye" xmlns="http://www.w3.org/2000/svg" width="1em" height="1em" viewBox="0 0 24 24" fill="currentColor">
    <path d="M15.773 12.973 14.65 11.85c.15-.828-.086-1.573-.709-2.234-.622-.66-1.386-.916-2.29-.766l-1.124-1.123A3.453 3.453 0 0 1 12 7.423c1.135 0 2.098.396 2.89 1.188.791.791 1.187 1.754 1.187 2.889 0 .282-.025.545-.076.788-.05.244-.127.472-.228.685Zm3.18 3.112L17.85 15.05a10.951 10.951 0 0 0 1.688-1.588A8.901 8.901 0 0 0 20.8 11.5a9.848 9.848 0 0 0-3.587-4.013C15.654 6.497 13.917 6 12 6c-.483 0-.958.033-1.425.1a9.622 9.622 0 0 0-1.375.3L8.035 5.235a10.096 10.096 0 0 1 1.936-.556c.66-.12 1.335-.179 2.03-.179 2.343 0 4.456.646 6.34 1.938 1.883 1.293 3.256 2.98 4.12 5.062a11.29 11.29 0 0 1-1.435 2.502 11.083 11.083 0 0 1-2.072 2.083Zm.809 5.784-4.046-4.015a10.85 10.85 0 0 1-1.705.465A10.6 10.6 0 0 1 12 18.5c-2.35 0-4.464-.646-6.341-1.939-1.877-1.292-3.25-2.979-4.121-5.061a11.11 11.11 0 0 1 1.43-2.472A11.367 11.367 0 0 1 4.9 7.038l-2.77-2.8 1.055-1.053 17.63 17.63-1.053 1.054ZM5.954 8.092c-.528.42-1.042.926-1.541 1.517-.5.59-.904 1.22-1.213 1.891a9.834 9.834 0 0 0 3.588 4.012C8.346 16.505 10.083 17 12 17a8.08 8.08 0 0 0 1.36-.115c.451-.077.834-.157 1.148-.239l-1.266-1.296a3.606 3.606 0 0 1-1.242.227c-1.134 0-2.098-.396-2.89-1.188-.791-.791-1.187-1.754-1.187-2.889 0-.203.02-.414.062-.636.04-.22.096-.423.165-.606L5.954 8.092Z"/>
  </svg>`;
}

// ── Chart Builder ─────────────────────────────────────────────────────────────

/**
 * Renders a Chart.js pie chart from the VirusTotal last_analysis_stats object.
 *
 * @param {object} stats - Keys are category names, values are engine counts.
 */
function renderPieChart(stats) {
  const labels = Object.keys(stats);
  const values = Object.values(stats);

  // Colours ordered to match VirusTotal's category order in the stats object
  const backgroundColors = [
    "#ff4d4d",  // malicious
    "#ffcccc",  // suspicious
    "#66ffff",  // undetected
    "#79ff4d",  // harmless
    "#ffff66",  // timeout
    "#cc66ff",  // confirmed-timeout
    "#ffb366",  // failure
    "#c2c2a3",  // type-unsupported
  ];

  const chartConfig = {
    type: "pie",
    data: {
      labels,
      datasets: [{
        label: "",
        data: values,
        backgroundColor: backgroundColors,
        borderColor: ["#fff"],
        borderWidth: 1,
      }],
    },
    options: {
      responsive: true,
      aspectRatio: 1,
      maintainAspectRatio: true,
      plugins: {
        legend: { position: "top", labels: { color: "#fff" } },
        tooltip: { enabled: true },
        datalabels: {
          // Show percentage label only for non-zero slices
          formatter: (value, ctx) => {
            if (value <= 0) return null;
            const total = ctx.chart.data.datasets[0].data.reduce((a, b) => a + b, 0);
            return ((value / total) * 100).toFixed(0) + "%";
          },
          color: "#000000",
          font: { size: 15 },
        },
      },
    },
    plugins: [ChartDataLabels],
  };

  const ctx = document.getElementById("myPieChart").getContext("2d");
  new Chart(ctx, chartConfig);
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/** Reloads the page, resetting the file input and all UI state. */
function relobtn() {
  location.reload();
}

/** Returns the HTML string for the reload button. */
function getReloadButtonHTML() {
  return `<button class="reload-button" onclick="relobtn()">
    <svg class="svg-icon" fill="none" height="20" viewBox="0 0 20 20" width="20" xmlns="http://www.w3.org/2000/svg">
      <g stroke="#ff342b" stroke-linecap="round" stroke-width="1.5">
        <path d="m3.33337 10.8333c0 3.6819 2.98477 6.6667 6.66663 6.6667 3.682 0 6.6667-2.9848 6.6667-6.6667 0-3.68188-2.9847-6.66664-6.6667-6.66664-1.29938 0-2.51191.37174-3.5371 1.01468"/>
        <path d="m7.69867 1.58163-1.44987 3.28435c-.18587.42104.00478.91303.42582 1.0989l3.28438 1.44986"/>
      </g>
    </svg>
    <span class="lable">Reload</span>
  </button>`;
}

// ── Main Function ─────────────────────────────────────────────────────────────

/**
 * Main entry point triggered when a file is selected.
 * Orchestrates: hash → upload → fetch report → render.
 *
 * @returns {Promise<void>}
 */
async function mainfun() {
  const fileInput = document.getElementById("fileInput");
  const file = fileInput.files[0];

  if (!file) {
    alert("Please select a file.");
    return;
  }

  // Guard against files that exceed VirusTotal's standard endpoint limit
  if (file.size > MAX_FILE_SIZE) {
    alert("File is too large. Please select a file under 32 MB.");
    return;
  }

  const formData = new FormData();
  formData.append("file", file);

  // ── Show loader ──
  const loader = document.createElement("div");
  loader.setAttribute("class", "loader-parent");
  loader.setAttribute("id", "loader-parent");
  loader.innerHTML = `<p class="loader-heading">Computing hash...</p><div class="loader"></div>`;
  document.getElementById("input-div").replaceWith(loader);
  document.getElementById("fileSizeWarning").hidden = true;

  // Helper to update the loader text as each step progresses
  const setStatus = (msg) => {
    const heading = document.getElementById("loader-parent")?.querySelector(".loader-heading");
    if (heading) heading.textContent = msg;
  };

  try {
    // ── Step 1: Compute SHA-256 hash locally (no network) ──
    // Must be awaited before the upload so `fileHash` is ready for Step 3.
    const fileHash = await sha256(file);

    // ── Step 2: Upload the file via the Vercel proxy ──
    setStatus("Uploading...");
    await uploadFile(formData);

    // ── Step 3: Fetch the analysis report by hash via the Vercel proxy ──
    setStatus("Fetching report...");
    const response = await fetchFileReport(fileHash);

    const analysisResults = response.data.attributes.last_analysis_results;
    if (Object.keys(analysisResults).length === 0) {
      throw new Error("No analysis results found. Please try again.");
    }

    // ── Step 4: Render the report UI ──
    const reportBox = document.createElement("div");
    reportBox.innerHTML = `
      <div class="heading"><h1>FILE REPORT</h1></div>
      <div id="chart-container">
        <canvas id="myPieChart" width="200" height="200"></canvas>
      </div>
      <div class="container" id="con"></div>`;
    document.getElementById("loader-parent").replaceWith(reportBox);

    renderPieChart(response.data.attributes.last_analysis_stats);

    const container = document.getElementById("con");
    for (const [, value] of Object.entries(analysisResults)) {
      const div = document.createElement("div");
      // Both classes are set at once to avoid the overwrite bug from setAttribute("class",...)
      div.className = `respon ${value.category}`;
      div.innerHTML = `
        <div>${value.engine_name}</div>
        <div>${value.category}</div>
        <div>${getCategoryIcon(value.category)}</div>`;
      container.appendChild(div);
    }

    // Add a reload button to the navbar
    const reloadWrapper = document.createElement("div");
    reloadWrapper.innerHTML = getReloadButtonHTML();
    document.getElementById("navbar").appendChild(reloadWrapper);

  } catch (error) {
    // ── Show error card ──
    const errDiv = document.createElement("div");
    errDiv.setAttribute("class", "err-div");
    errDiv.setAttribute("id", "err-div");
    errDiv.innerHTML = `
      <h2>${error.message}</h2>
      <div>${getReloadButtonHTML()}</div>`;
    document.getElementById("parent").replaceWith(errDiv);
  }
}
