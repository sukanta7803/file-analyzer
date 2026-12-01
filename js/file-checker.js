/**
 * @file js/file-checker.js
 * @description Handles file SHA-256 hashing, uploading to VirusTotal,
 *              and displaying the scan report on the File Checker page.
 *
 * Depends on shared helpers from js/report-utils.js.
 */

// ---------------------------------------------------------------------------
// Configuration & Limits
// ---------------------------------------------------------------------------

const API_KEY =
  "713ffc490ba8cfd9cf8b53608cbe6694de48aeb3f740550fdcec51951cb2a7d0";
const VT_FILES_URL = "https://www.virustotal.com/api/v3/files";

const STANDARD_FILE_LIMIT = 33554432; // 32 MB in bytes
const LARGE_FILE_LIMIT = 209715200; // 200 MB in bytes

// ---------------------------------------------------------------------------
// Event Listener
// ---------------------------------------------------------------------------

document.getElementById("fileInput").addEventListener("change", handleFileScan);

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/**
 * Computes the SHA-256 hash of a browser File object using WebCrypto.
 *
 * @param {File} file - Selected file to hash.
 * @returns {Promise<string>} Lowercase hexadecimal SHA-256 digest.
 */
async function computeSha256(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();

    reader.onload = function (event) {
      const buffer = new Uint8Array(event.target.result);
      crypto.subtle
        .digest("SHA-256", buffer)
        .then((hashBuffer) => {
          const hashArray = Array.from(new Uint8Array(hashBuffer));
          const hashHex = hashArray
            .map((byte) => ("00" + byte.toString(16)).slice(-2))
            .join("");
          resolve(hashHex);
        })
        .catch(reject);
    };

    reader.onerror = function () {
      reject(new Error("File could not be read!"));
    };

    reader.readAsArrayBuffer(file);
  });
}

// ---------------------------------------------------------------------------
// VirusTotal API Helpers
// ---------------------------------------------------------------------------

/**
 * Requests a dedicated upload URL from VirusTotal for files larger than 32 MB.
 *
 * @returns {Promise<string>} Pre-signed upload URL.
 */
async function getLargeUploadUrl() {
  console.log("Requesting upload URL for large file...");
  const response = await fetch(`${VT_FILES_URL}/upload_url`, {
    method: "GET",
    headers: { "x-apikey": API_KEY },
  });

  if (!response.ok) {
    throw new Error("Failed to retrieve upload URL");
  }

  const data = await response.json();
  return data.data;
}

/**
 * Uploads a large file (32 MB – 200 MB) using VirusTotal's dedicated upload URL.
 *
 * @param {FormData} formData - Multipart payload containing the file.
 * @returns {Promise<object>} Parsed API response.
 */
async function uploadLargeFile(formData) {
  const uploadUrl = await getLargeUploadUrl();

  console.log("Uploading large file...");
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
 * Uploads a standard file (<= 32 MB) directly to VirusTotal's `/files` endpoint.
 *
 * @param {FormData} formData - Multipart payload containing the file.
 * @returns {Promise<void>}
 */
async function uploadStandardFile(formData) {
  const analysisResponse = await fetch(VT_FILES_URL, {
    method: "POST",
    headers: { "x-apikey": API_KEY },
    body: formData,
  });

  const response = await analysisResponse.json();
  if (Object.prototype.hasOwnProperty.call(response, "error")) {
    throw new Error(response.error.code);
  }
  console.log("File uploaded successfully:", response);
}

/**
 * Fetches the VirusTotal analysis report for a file by its SHA-256 hash.
 *
 * @param {string} fileHash - Lowercase hex SHA-256 hash.
 * @returns {Promise<object>} Full VirusTotal file report payload.
 */
async function fetchFileReport(fileHash) {
  const analysisResponse = await fetch(`${VT_FILES_URL}/${fileHash}`, {
    method: "GET",
    headers: {
      accept: "application/json",
      "x-apikey": API_KEY,
    },
  });

  const response = await analysisResponse.json();
  if (Object.prototype.hasOwnProperty.call(response, "error")) {
    throw new Error(response.error.code);
  }
  return response;
}

// ---------------------------------------------------------------------------
// Main Scan Flow
// ---------------------------------------------------------------------------

/**
 * Handles file selection: hashes the file, uploads it, fetches its report,
 * and renders the chart + per-engine breakdown.
 */
async function handleFileScan() {
  const fileInput = document.getElementById("fileInput");
  const file = fileInput.files[0];

  if (!file) {
    alert("Please select a file.");
    return;
  }

  const formData = new FormData();
  formData.append("file", file);

  // Swap upload input for the loading indicator
  document
    .getElementById("input-div")
    .replaceWith(createLoaderElement("Uploading..."));
  document.getElementById("fileSizeWarning").hidden = true;

  try {
    // Compute hash first so it is guaranteed ready before looking up the report
    const fileHash = await computeSha256(file);
    console.log("SHA-256:", fileHash);

    if (file.size >= STANDARD_FILE_LIMIT && file.size <= LARGE_FILE_LIMIT) {
      await uploadLargeFile(formData);
    } else if (file.size <= STANDARD_FILE_LIMIT) {
      await uploadStandardFile(formData);
    } else {
      throw new Error("File size is too big");
    }

    const response = await fetchFileReport(fileHash);
    console.log("Analysis data fetched successfully:", response);

    const analysisResults = response.data.attributes.last_analysis_results;
    if (Object.keys(analysisResults).length === 0) {
      throw new Error("No analysis results found, please try again.");
    }

    // Render report heading, pie chart, and engine result grid
    const reportContainer = document.createElement("div");
    reportContainer.innerHTML = `
      <div class="heading"><h1>FILE REPORT</h1></div>
      <div id="chart-container">
        <canvas id="myPieChart" width="200" height="200"></canvas>
      </div>
      <div class="container" id="con"></div>
    `;
    document.getElementById("loader-parent").replaceWith(reportContainer);

    renderPieChart("myPieChart", response.data.attributes.last_analysis_stats);
    renderAnalysisGrid("con", analysisResults);

    // Add Reload button to navbar
    const reloadWrapper = document.createElement("div");
    reloadWrapper.innerHTML = getReloadButtonHTML();
    document.getElementById("navbar").append(reloadWrapper);
  } catch (error) {
    renderErrorCard("parent", error);
  }
}
