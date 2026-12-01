/**
 * @file js/url-checker.js
 * @description Handles URL submission to VirusTotal and displays the
 *              scan report on the URL Checker page.
 *
 * Depends on shared helpers from js/report-utils.js.
 */

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const API_KEY =
  "713ffc490ba8cfd9cf8b53608cbe6694de48aeb3f740550fdcec51951cb2a7d0";
const VT_URLS_ENDPOINT = "https://www.virustotal.com/api/v3/urls";

// ---------------------------------------------------------------------------
// Helpers & VirusTotal API Calls
// ---------------------------------------------------------------------------

/**
 * Encodes a URL into the unpadded base64url identifier expected by VirusTotal.
 *
 * @param {string} url - Raw URL entered by the user.
 * @returns {string} Base64url-encoded identifier.
 */
function urlToIdentifier(url) {
  return btoa(url).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Submits a URL to VirusTotal for scanning.
 *
 * @param {string} url - Target URL to scan.
 * @returns {Promise<void>}
 */
async function submitUrlForScan(url) {
  const analysisResponse = await fetch(VT_URLS_ENDPOINT, {
    method: "POST",
    headers: {
      accept: "application/json",
      "x-apikey": API_KEY,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ url }),
  });

  const response = await analysisResponse.json();
  console.log("URL submission response:", response);

  if (Object.prototype.hasOwnProperty.call(response, "error")) {
    throw new Error(response.error.code);
  }
}

/**
 * Fetches the VirusTotal analysis report for a URL identifier.
 *
 * @param {string} urlIdentifier - Base64url-encoded URL identifier.
 * @returns {Promise<object>} Full VirusTotal URL report payload.
 */
async function fetchUrlReport(urlIdentifier) {
  const analysisResponse = await fetch(`${VT_URLS_ENDPOINT}/${urlIdentifier}`, {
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
// Form Submission Flow
// ---------------------------------------------------------------------------

document
  .getElementById("urlForm")
  .addEventListener("submit", async function (event) {
    event.preventDefault();

    const url = document.getElementById("input-field").value;

    // Replace form with loading indicator while scanning
    document
      .getElementById("urlForm")
      .replaceWith(createLoaderElement("Uploading..."));

    try {
      const urlIdentifier = urlToIdentifier(url);
      console.log("URL Identifier:", urlIdentifier);

      await submitUrlForScan(url);
      const response = await fetchUrlReport(urlIdentifier);
      console.log("Analysis data fetched successfully:", response);

      // Render report heading, pie chart, and engine result grid
      const reportContainer = document.createElement("div");
      reportContainer.innerHTML = `
      <div class="heading"><h1>HERE'S YOUR REPORT</h1></div>
      <div id="chart-container">
        <canvas id="myPieChart" width="200" height="200"></canvas>
      </div>
      <div class="container" id="con"></div>
    `;
      document.getElementById("loader-parent").replaceWith(reportContainer);

      renderPieChart(
        "myPieChart",
        response.data.attributes.last_analysis_stats,
      );
      renderAnalysisGrid("con", response.data.attributes.last_analysis_results);
    } catch (error) {
      renderErrorCard("loader-parent", error);
    }
  });
