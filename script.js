
// ==========================================
// SAIF // URL SECURITY SYSTEM
// FRONTEND SCANNER
// ==========================================


// ==========================================
// DISPLAY SCANNING SCREEN
// ==========================================

function showScanning(message) {

    const result = document.getElementById("result");

    result.innerHTML = `
        <div class="scanning">
            <div class="scan-title">[ SCANNING... ]</div>
            <div class="scan-text">ANALYZING URL SECURITY</div>

            <div class="scan-bar">
                <div class="scan-progress"></div>
            </div>

            <div class="scan-status">
                ${message}
            </div>
        </div>
    `;

}


// ==========================================
// DISPLAY SECURITY RESULT SAFELY
// ==========================================

function displayResult(riskLevel, riskScore, explanation) {

    const result = document.getElementById("result");

    let riskClass = "safe";

    if (riskLevel === "Potentially Malicious") {
        riskClass = "danger";
    }
    else if (
        riskLevel === "Suspicious" ||
        riskLevel === "Domain Not Found"
    ) {
        riskClass = "warning";
    }
    else if (riskLevel === "Invalid URL") {
        riskClass = "danger";
    }

    // Remove the previous result
    result.replaceChildren();

    // Create risk information panel
    const riskBox = document.createElement("div");
    riskBox.className = `risk-box ${riskClass}`;

    const heading = document.createElement("h2");
    heading.textContent = `Risk Level: ${riskLevel}`;

    const score = document.createElement("p");
    score.textContent = `📊 Our Risk Score: ${riskScore}/100`;

    riskBox.append(heading, score);

    // Display explanation as plain text.
    // External AI output is NEVER interpreted as HTML.
    const explanationBox = document.createElement("pre");
    explanationBox.textContent = explanation || "No explanation was provided.";

    result.append(riskBox, explanationBox);

}


// ==========================================
// CHECK URL
// ==========================================

async function checkURL() {

    const urlInput = document.getElementById("urlInput");
    const result = document.getElementById("result");

    const url = urlInput.value.trim();

    if (!url) {
        result.textContent = "Please enter a URL.";
        return;
    }

    showScanning("CONNECTING TO SECURITY ENGINES...");

    try {

        // =====================================
        // 1. START VIRUSTOTAL ANALYSIS
        // =====================================

        const response = await fetch("/api/analyze-url", {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                url: url
            })
        });

        const data = await response.json();

        if (!response.ok || data.error) {

            result.textContent =
                "❌ " + (data.error || "Unable to start analysis.");

            return;
        }


        // =====================================
        // 2. HANDLE URL VALIDATION RESULT
        // =====================================

        if (data.invalidUrl === true) {

            displayResult(
                data.riskLevel || "Invalid URL",
                data.riskScore ?? 0,
                data.result || "The URL could not be analyzed."
            );

            return;
        }


        // =====================================
        // 3. GET VIRUSTOTAL ANALYSIS ID
        // =====================================

        const analysisId = data.analysisId;

        if (!analysisId) {

            result.textContent =
                "❌ Could not start VirusTotal analysis.";

            return;
        }


        // =====================================
        // 4. WAIT FOR VIRUSTOTAL
        // =====================================

        let completedData = null;

        const maxAttempts = 20;

        for (
            let attempt = 1;
            attempt <= maxAttempts;
            attempt++
        ) {

            showScanning(
                `VIRUSTOTAL ANALYSIS IN PROGRESS...<br>CHECK ${attempt}/${maxAttempts}`
            );

            // Wait 3 seconds before checking
            await new Promise(resolve =>
                setTimeout(resolve, 3000)
            );


            // =====================================
            // CHECK ANALYSIS STATUS
            // =====================================

            const checkResponse = await fetch(
                `/api/analysis/${encodeURIComponent(analysisId)}`
            );

            const checkData = await checkResponse.json();

            if (!checkResponse.ok || checkData.error) {

                result.textContent =
                    "❌ " + (checkData.error || "Analysis check failed.");

                return;
            }


            // =====================================
            // ANALYSIS COMPLETE
            // =====================================

            if (checkData.completed === true) {

                completedData = checkData;

                break;
            }

        }


        // =====================================
        // 5. HANDLE TIMEOUT
        // =====================================

        if (!completedData) {

            result.replaceChildren();

            const timeoutBox = document.createElement("div");
            timeoutBox.className = "risk-box scanning";

            const heading = document.createElement("h2");
            heading.textContent = "⏳ Analysis Still In Progress";

            const message = document.createElement("p");
            message.textContent =
                "VirusTotal has not finished analyzing this URL yet.";

            const advice = document.createElement("p");
            advice.textContent =
                "Please try again shortly.";

            timeoutBox.append(heading, message, advice);

            result.appendChild(timeoutBox);

            return;
        }


        // =====================================
        // 6. DISPLAY COMPLETED RESULT
        // =====================================

        displayResult(
            completedData.riskLevel || "Unknown",
            completedData.riskScore ?? 0,
            completedData.result || "No analysis explanation available."
        );

    }

    catch (error) {

        console.error("URL SCANNER ERROR:", error);

        result.textContent =
            "❌ Could not connect to the server. Please try again.";

    }

}
// ==========================================
// MATRIX BACKGROUND
// ==========================================

const matrixCanvas = document.createElement("canvas");
const matrixContext = matrixCanvas.getContext("2d");

matrixCanvas.id = "matrix-background";

matrixCanvas.style.position = "fixed";
matrixCanvas.style.top = "0";
matrixCanvas.style.left = "0";
matrixCanvas.style.width = "100%";
matrixCanvas.style.height = "100%";
matrixCanvas.style.zIndex = "-1";
matrixCanvas.style.pointerEvents = "none";

document.body.prepend(matrixCanvas);

const matrixCharacters = "0123456789ABCDEF";
const matrixFontSize = 16;

let matrixColumns = 0;
let matrixDrops = [];

function resizeMatrix() {
    matrixCanvas.width = window.innerWidth;
    matrixCanvas.height = window.innerHeight;

    matrixColumns = Math.floor(
        matrixCanvas.width / matrixFontSize
    );

    matrixDrops = Array(matrixColumns).fill(1);
}

function drawMatrix() {
    matrixContext.fillStyle = "rgba(3, 6, 5, 0.12)";
    matrixContext.fillRect(
        0, 0,
        matrixCanvas.width,
        matrixCanvas.height
    );

    matrixContext.fillStyle = "#00ff88";
    matrixContext.font = matrixFontSize + "px monospace";

    for (let i = 0; i < matrixDrops.length; i++) {

        const character = matrixCharacters[
            Math.floor(Math.random() * matrixCharacters.length)
        ];

        matrixContext.fillText(
            character,
            i * matrixFontSize,
            matrixDrops[i] * matrixFontSize
        );

        if (
            matrixDrops[i] * matrixFontSize > matrixCanvas.height &&
            Math.random() > 0.975
        ) {
            matrixDrops[i] = 0;
        }

        matrixDrops[i]++;
    }
}

resizeMatrix();

window.addEventListener("resize", resizeMatrix);

setInterval(drawMatrix, 50);
