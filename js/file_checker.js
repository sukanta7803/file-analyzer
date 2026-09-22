/**
 * @file file_checker.js
 * @description Handles file upload, SHA-256 hash computation, and
 *              VirusTotal API integration for the SentinelSecure File Checker.
 *
 * Flow:
 *  1. User selects a file → SHA-256 hash is computed locally via WebCrypto.
 *  2. File is uploaded to VirusTotal (small files via /files, large files via upload URL).
 *  3. Analysis results are fetched using the computed hash and rendered as a pie chart + grid.
 */

// =============================================================================
// ⚠️  SECURITY WARNING — API KEY EXPOSURE
// This key is visible to anyone who views the page source because this is a
// purely client-side project. Please rotate this key regularly on:
// https://www.virustotal.com/gui/my-apikey
// For production use, proxy all API calls through a backend server so the key
// is never shipped to the browser.
// =============================================================================
const API_KEY = "713ffc490ba8cfd9cf8b53608cbe6694de48aeb3f740550fdcec51951cb2a7d0";

// VirusTotal file size limits (in bytes)
const SMALL_FILE_MAX  = 33_554_432;   // 32 MB  — use standard /files endpoint
const LARGE_FILE_MAX  = 209_715_200;  // 200 MB — use dynamic upload URL endpoint

// ── Event Listeners ──────────────────────────────────────────────────────────

// Kick off the full upload + analysis flow when a file is selected.
// NOTE: Hash computation is done *inside* mainfun (awaited sequentially) to
// avoid a race condition. Previously, calculateSha256 and mainfun were both
// triggered by the same change event simultaneously, meaning mainfun could
// try to use the hash before calculateSha256 had finished computing it —
// producing a fetch to `.../files/undefined` which fails with "Failed to fetch".
document.getElementById("fileInput").addEventListener("change", mainfun);

/**
 * Computes the SHA-256 hash of a File object using the browser's WebCrypto API.
 *
 * @param {File} file - The file to hash.
 * @returns {Promise<string>} Resolves to the lowercase hex SHA-256 digest.
 */
async function sha256(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();

    reader.onload = function (event) {
      const buffer = new Uint8Array(event.target.result);

      // Use the SubtleCrypto API to compute the digest
      crypto.subtle
        .digest("SHA-256", buffer)
        .then((hashBuffer) => {
          // Convert the raw ArrayBuffer to a lowercase hex string
          const hashHex = Array.from(new Uint8Array(hashBuffer))
            .map((byte) => byte.toString(16).padStart(2, "0"))
            .join("");
          resolve(hashHex);
        })
        .catch(reject);
    };

    reader.onerror = () => reject(new Error("File could not be read."));

    // Read the file as a binary buffer for hashing
    reader.readAsArrayBuffer(file);
  });
}

// ── VirusTotal Upload Helpers ─────────────────────────────────────────────────

/**
 * Fetches a one-time upload URL from VirusTotal for files larger than 32 MB.
 * This is required because the standard /files endpoint does not accept large files.
 *
 * @returns {Promise<string>} Resolves to the temporary upload URL.
 * @throws {Error} If the API request fails.
 */
async function getUploadUrl() {
  const response = await fetch("https://www.virustotal.com/api/v3/files/upload_url", {
    method: "GET",
    headers: { "x-apikey": API_KEY },
  });

  if (!response.ok) {
    throw new Error("Failed to retrieve upload URL from VirusTotal.");
  }

  const data = await response.json();
  return data.data; // The upload URL is in data.data
}

/**
 * Uploads a large file (32 MB – 200 MB) to VirusTotal using a dynamic upload URL.
 *
 * @param {FormData} formData - FormData containing the file under the key "file".
 * @returns {Promise<object>} Resolves to the VirusTotal analysis response object.
 * @throws {Error} If VirusTotal returns an error code in the response body.
 */
async function uploadLargeFile(formData) {
  const uploadUrl = await getUploadUrl();

  const analysisResponse = await fetch(uploadUrl, {
    method: "POST",
    headers: { "x-apikey": API_KEY },
    body: formData,
  });

  const response = await analysisResponse.json();

  if (Object.prototype.hasOwnProperty.call(response, "error")) {
    throw new Error(response.error.code);
  }

  return response;
}

/**
 * Uploads a small file (≤ 32 MB) to VirusTotal via the standard /files endpoint.
 *
 * @param {FormData} formData - FormData containing the file under the key "file".
 * @returns {Promise<void>}
 * @throws {Error} If VirusTotal returns an error code in the response body.
 */
async function uploadFile(formData) {
  const analysisResponse = await fetch("https://www.virustotal.com/api/v3/files", {
    method: "POST",
    headers: { "x-apikey": API_KEY },
    body: formData,
  });

  const response = await analysisResponse.json();

  if (Object.prototype.hasOwnProperty.call(response, "error")) {
    throw new Error(response.error.code);
  }
}

// ── SVG Icon Helper ───────────────────────────────────────────────────────────

/**
 * Returns an SVG icon string corresponding to a VirusTotal analysis category.
 *
 * @param {string} category - One of: "harmless", "undetected", "malicious",
 *                            "suspicious", "timeout", "confirmed-timeout",
 *                            "failure", or any other value (renders an eye icon).
 * @returns {string} An SVG HTML string.
 */
function getCategoryIcon(category) {
  // ✔ Safe/clean result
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

  // ⏱ Scan timed out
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

  // 👁 Type unsupported or unknown category
  return `<svg class="eye" xmlns="http://www.w3.org/2000/svg" width="1em" height="1em" viewBox="0 0 24 24" fill="currentColor">
    <path d="M15.773 12.973 14.65 11.85c.15-.828-.086-1.573-.709-2.234-.622-.66-1.386-.916-2.29-.766l-1.124-1.123A3.453 3.453 0 0 1 12 7.423c1.135 0 2.098.396 2.89 1.188.791.791 1.187 1.754 1.187 2.889 0 .282-.025.545-.076.788-.05.244-.127.472-.228.685Zm3.18 3.112L17.85 15.05a10.951 10.951 0 0 0 1.688-1.588A8.901 8.901 0 0 0 20.8 11.5a9.848 9.848 0 0 0-3.587-4.013C15.654 6.497 13.917 6 12 6c-.483 0-.958.033-1.425.1a9.622 9.622 0 0 0-1.375.3L8.035 5.235a10.096 10.096 0 0 1 1.936-.556c.66-.12 1.335-.179 2.03-.179 2.343 0 4.456.646 6.34 1.938 1.883 1.293 3.256 2.98 4.12 5.062a11.29 11.29 0 0 1-1.435 2.502 11.083 11.083 0 0 1-2.072 2.083Zm.809 5.784-4.046-4.015a10.85 10.85 0 0 1-1.705.465A10.6 10.6 0 0 1 12 18.5c-2.35 0-4.464-.646-6.341-1.939-1.877-1.292-3.25-2.979-4.121-5.061a11.11 11.11 0 0 1 1.43-2.472A11.367 11.367 0 0 1 4.9 7.038l-2.77-2.8 1.055-1.053 17.63 17.63-1.053 1.054ZM5.954 8.092c-.528.42-1.042.926-1.541 1.517-.5.59-.904 1.22-1.213 1.891a9.834 9.834 0 0 0 3.588 4.012C8.346 16.505 10.083 17 12 17a8.08 8.08 0 0 0 1.36-.115c.451-.077.834-.157 1.148-.239l-1.266-1.296a3.606 3.606 0 0 1-1.242.227c-1.134 0-2.098-.396-2.89-1.188-.791-.791-1.187-1.754-1.187-2.889 0-.203.02-.414.062-.636.04-.22.096-.423.165-.606L5.954 8.092Z"/>
  </svg>`;
}

// ── Reload Helper ─────────────────────────────────────────────────────────────

/** Reloads the page, resetting the file input and all UI state. */
function relobtn() {
  location.reload();
}

// ── Chart Builder ─────────────────────────────────────────────────────────────

/**
 * Builds and renders a Chart.js pie chart from VirusTotal analysis stats.
 *
 * @param {object} stats - The `last_analysis_stats` object from the VT response.
 */
function renderPieChart(stats) {
  const labels = Object.keys(stats);
  const values = Object.values(stats);

  // Colours are ordered to match the VirusTotal category order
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

  const chartData = {
    labels,
    datasets: [{
      label: "",
      data: values,
      backgroundColor: backgroundColors,
      borderColor: ["#fff"],
      borderWidth: 1,
    }],
  };

  const chartConfig = {
    type: "pie",
    data: chartData,
    options: {
      responsive: true,
      aspectRatio: 1,
      maintainAspectRatio: true,
      plugins: {
        legend: {
          position: "top",
          labels: { color: "#fff" },
        },
        tooltip: { enabled: true },
        datalabels: {
          // Show percentage labels only for non-zero slices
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

// ── Reload Button HTML ────────────────────────────────────────────────────────

/** Returns the HTML string for the reload button appended to the navbar. */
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
 * Orchestrates: hash computation → file upload → analysis fetch → report render.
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

  const fileSizeInBytes = file.size;
  const formData = new FormData();
  formData.append("file", file);

  // ── Show uploading loader ──
  const loader = document.createElement("div");
  loader.setAttribute("class", "loader-parent");
  loader.setAttribute("id", "loader-parent");
  loader.innerHTML = `<p class="loader-heading">Computing hash...</p><div class="loader"></div>`;
  document.getElementById("input-div").replaceWith(loader);
  document.getElementById("fileSizeWarning").hidden = true;

  try {
    // ── Step 1: Compute SHA-256 hash locally BEFORE starting any network call ──
    // IMPORTANT: This must be awaited here so the hash is ready when we build
    // the analysis URL in Step 3. Doing this in a separate "change" event listener
    // caused a race condition: both listeners fired at the same time, and mainfun
    // could reach the fetch call before calculateSha256 had finished —
    // producing requests to `.../files/undefined` that fail with "Failed to fetch".
    const fileHash = await sha256(file);

    // ── Step 2: Upload the file to VirusTotal ──
    loader.querySelector(".loader-heading").textContent = "Uploading...";

    if (fileSizeInBytes > LARGE_FILE_MAX) {
      // File exceeds the 200 MB VirusTotal hard limit
      throw new Error("File size is too large. Maximum supported size is 200 MB.");
    } else if (fileSizeInBytes >= SMALL_FILE_MAX) {
      // Between 32 MB and 200 MB — use the dynamic upload URL
      await uploadLargeFile(formData);
    } else {
      // Under 32 MB — use the standard endpoint
      await uploadFile(formData);
    }

    // ── Step 3: Fetch analysis report using the computed SHA-256 hash ──
    loader.querySelector(".loader-heading").textContent = "Fetching report...";

    const analysisResponse = await fetch(
      `https://www.virustotal.com/api/v3/files/${fileHash}`,
      {
        method: "GET",
        headers: {
          accept: "application/json",
          "x-apikey": API_KEY,
        },
      }
    );

    const response = await analysisResponse.json();

    if (Object.prototype.hasOwnProperty.call(response, "error")) {
      throw new Error(response.error.code);
    }

    const analysisResults = response.data.attributes.last_analysis_results;
    if (Object.keys(analysisResults).length === 0) {
      throw new Error("No analysis results found. Please try again.");
    }

    // ── Step 4: Build the report UI ──
    const reportBox = document.createElement("div");
    reportBox.innerHTML = `
      <div class="heading"><h1>FILE REPORT</h1></div>
      <div id="chart-container">
        <canvas id="myPieChart" width="200" height="200"></canvas>
      </div>
      <div class="container" id="con"></div>`;
    document.getElementById("loader-parent").replaceWith(reportBox);

    // Render the pie chart with summary stats
    renderPieChart(response.data.attributes.last_analysis_stats);

    // Render one row per scanning engine result
    const container = document.getElementById("con");
    for (const [, value] of Object.entries(analysisResults)) {
      const div = document.createElement("div");

      // BUG FIX: Use className to set both classes at once.
      // Previously, two setAttribute("class", ...) calls were used and the
      // second silently overwrote the first, losing the "respon" class.
      div.className = `respon ${value.category}`;

      div.innerHTML = `
        <div>${value.engine_name}</div>
        <div>${value.category}</div>
        <div>${getCategoryIcon(value.category)}</div>`;
      container.appendChild(div);
    }

    // Append a reload button to the navbar
    const reloadWrapper = document.createElement("div");
    reloadWrapper.innerHTML = getReloadButtonHTML();
    document.getElementById("navbar").appendChild(reloadWrapper);

  } catch (error) {
    // Provide a clearer message for the generic "Failed to fetch" network error.
    // This typically means the browser blocked the request due to CORS, an
    // ad-blocker, or there is no internet connection.
    let displayMessage = error.message;
    if (error.message === "Failed to fetch") {
      displayMessage =
        "Network error: could not reach VirusTotal. " +
        "This may be caused by a CORS restriction, an ad blocker, or no internet connection. " +
        "Open the browser console (F12 → Console) for the exact error.";
    }

    // ── Show error card with a reload option ──
    const errDiv = document.createElement("div");
    errDiv.setAttribute("class", "err-div");
    errDiv.setAttribute("id", "err-div");
    errDiv.innerHTML = `
      <h2>${displayMessage}</h2>
      <div>${getReloadButtonHTML()}</div>`;
    document.getElementById("parent").replaceWith(errDiv);
  }
}
