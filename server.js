
const express = require("express");
const axios = require("axios");
const dns = require("dns").promises;
require("dotenv").config();

const app = express();
const router = express.Router();

app.use(express.json({ limit: "10kb" }));

const VIRUSTOTAL_API_KEY = process.env.VIRUSTOTAL_API_KEY;
const OPENROUTER_API_KEY = process.env.OPENROUTER_API_KEY;


// =====================================
// OPENROUTER AI FUNCTION
// =====================================

async function generateAIResponse(prompt) {

    if (!OPENROUTER_API_KEY) {
        throw new Error("OpenRouter API key is missing.");
    }

    const response = await axios.post(
        "https://openrouter.ai/api/v1/chat/completions",
        {
            model: "openrouter/free",
            messages: [
                {
                    role: "user",
                    content: prompt
                }
            ]
        },
        {
            headers: {
                "Authorization": `Bearer ${OPENROUTER_API_KEY}`,
                "Content-Type": "application/json"
            },
            timeout: 20000
        }
    );

    const content = response.data?.choices?.[0]?.message?.content;

    if (typeof content !== "string" || !content.trim()) {
        throw new Error("AI returned an empty response.");
    }

    return content.trim();
}


// =====================================
// URL VALIDATION
// =====================================

function validateURL(value) {

    if (typeof value !== "string" || !value.trim()) {
        return {
            valid: false,
            message: "A URL is required."
        };
    }

    const cleanUrl = value.trim();

    if (cleanUrl.length > 2048) {
        return {
            valid: false,
            message: "URL is too long."
        };
    }

    try {

        const parsedURL = new URL(cleanUrl);

        if (
            !["http:", "https:"].includes(parsedURL.protocol) ||
            !parsedURL.hostname ||
            parsedURL.username ||
            parsedURL.password
        ) {
            throw new Error("Unsupported URL.");
        }

        return {
            valid: true,
            cleanUrl,
            parsedURL
        };

    } catch {

        return {
            valid: false,
            message: "Invalid URL. Enter a valid HTTP or HTTPS address."
        };

    }
}


// =====================================
// INVALID URL RESPONSE
// =====================================

function invalidURLResponse(res, riskLevel, explanation) {

    return res.json({
        completed: true,
        invalidUrl: true,
        riskLevel,
        riskScore: 0,
        result: `Risk Level:
${riskLevel}

Explanation:
${explanation}

Security Findings:
The URL could not proceed to a VirusTotal security analysis.

Recommendation:
Check the spelling and verify the website address before continuing.`
    });

}


// =====================================
// START URL ANALYSIS
// =====================================

router.post("/analyze-url", async (req, res) => {

    try {

        const validation = validateURL(req.body?.url);

        if (!validation.valid) {
            return res.status(400).json({
                error: validation.message
            });
        }

        const { cleanUrl, parsedURL } = validation;

        if (!VIRUSTOTAL_API_KEY) {
            return res.status(503).json({
                error: "VirusTotal API configuration is unavailable."
            });
        }


        // =====================================
        // DNS CHECK
        // =====================================

        console.log("DNS CHECK RUNNING:", parsedURL.hostname);

        try {

            await dns.lookup(parsedURL.hostname);

        } catch (error) {

            console.error("DNS CHECK ERROR:", error.code);

            if (error.code === "ENOTFOUND") {

                return invalidURLResponse(
                    res,
                    "Domain Not Found",
                    `The domain "${parsedURL.hostname}" could not be found through DNS.`
                );

            }

            if (error.code !== "EAI_AGAIN") {
                return res.status(503).json({
                    error: "Unable to complete the DNS check."
                });
            }

            console.log("Temporary DNS issue. Continuing with VirusTotal.");

        }


        // =====================================
        // SUBMIT URL TO VIRUSTOTAL
        // =====================================

        const formData = new URLSearchParams();

        formData.append("url", cleanUrl);

        const scanResponse = await axios.post(
            "https://www.virustotal.com/api/v3/urls",
            formData,
            {
                headers: {
                    "x-apikey": VIRUSTOTAL_API_KEY,
                    "Content-Type": "application/x-www-form-urlencoded"
                },
                timeout: 20000
            }
        );

        const analysisId = scanResponse.data?.data?.id;

        if (!analysisId) {
            throw new Error("VirusTotal did not return an analysis ID.");
        }

        return res.json({
            analysisId,
            status: "queued"
        });

    } catch (error) {

        console.error("START ANALYSIS ERROR:", error.response?.data || error.message);

        return res.status(500).json({
            error: "Unable to start URL analysis. Please try again."
        });

    }

});


// =====================================
// CHECK VIRUSTOTAL ANALYSIS
// =====================================

router.get("/analysis/:analysisId", async (req, res) => {

    try {

        const { analysisId } = req.params;

        if (
            typeof analysisId !== "string" ||
            !/^[A-Za-z0-9_-]{1,250}$/.test(analysisId)
        ) {
            return res.status(400).json({
                error: "Invalid analysis ID."
            });
        }

        if (!VIRUSTOTAL_API_KEY) {
            return res.status(503).json({
                error: "VirusTotal API configuration is unavailable."
            });
        }


        // =====================================
        // FETCH VIRUSTOTAL ANALYSIS
        // =====================================

        const analysisResponse = await axios.get(
            `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(analysisId)}`,
            {
                headers: {
                    "x-apikey": VIRUSTOTAL_API_KEY
                },
                timeout: 15000
            }
        );

        const analysis = analysisResponse.data?.data;

        const status = analysis?.attributes?.status || "unknown";


        // =====================================
        // STILL PROCESSING
        // =====================================

        if (status !== "completed") {

            return res.json({
                completed: false,
                status
            });

        }


        // =====================================
        // SECURITY STATISTICS
        // =====================================

        const stats = analysis?.attributes?.stats || {};

        const malicious = Number(stats.malicious) || 0;
        const suspicious = Number(stats.suspicious) || 0;
        const harmless = Number(stats.harmless) || 0;
        const undetected = Number(stats.undetected) || 0;


        // =====================================
        // APPLICATION RISK SCORE
        // =====================================

        let riskScore = 0;

        riskScore += malicious * 25;
        riskScore += suspicious * 15;

        if (riskScore > 100) {
            riskScore = 100;
        }

        let riskLevel;

        if (riskScore >= 60) {
            riskLevel = "Potentially Malicious";
        }
        else if (riskScore >= 20) {
            riskLevel = "Suspicious";
        }
        else {
            riskLevel = "No Current Detections";
        }


        // =====================================
        // BUILD FINDINGS
        // =====================================

        const findings = `
VirusTotal results:

Risk Level: ${riskLevel}

Our Risk Score: ${riskScore}/100

Malicious detections: ${malicious}

Suspicious detections: ${suspicious}

Harmless detections: ${harmless}

Undetected: ${undetected}

Analysis status: ${status}

Analysis completed: true
`;


        // =====================================
        // GENERATE AI EXPLANATION
        // =====================================

        const prompt = `
You are a cybersecurity URL-analysis assistant.

Analyze ONLY the completed VirusTotal findings below.

${findings}

Return your answer using ONLY these three headings:

Explanation:
Security Findings:
Recommendation:

Rules:

- Do not invent security results.
- Do not change or calculate another risk score.
- Do not include a Risk Level heading.
- Do not claim a URL is definitely safe.
- Explain that security detections are evidence, not a guarantee.
- Clearly mention malicious detections when greater than zero.
- Clearly mention suspicious detections when greater than zero.
- Call the score "Application Risk Score".
- Never claim VirusTotal calculated our custom score.
- Keep the explanation clear and understandable.
`;


        let aiResult;

        try {

            aiResult = await generateAIResponse(prompt);

        } catch (aiError) {

            console.error("OPENROUTER ERROR:", aiError.message);

            aiResult = `
Explanation:
The VirusTotal analysis completed successfully. The application calculated its risk score using the available security detections.

Security Findings:
Malicious detections: ${malicious}
Suspicious detections: ${suspicious}
Harmless detections: ${harmless}
Undetected: ${undetected}

Recommendation:
Treat the results as security evidence rather than a guarantee. Exercise caution when visiting unfamiliar websites.
`;

        }


        // =====================================
        // SEND COMPLETED RESULT
        // =====================================

        return res.json({

            completed: true,

            result: `Risk Level:
${riskLevel}

${aiResult}`,

            riskLevel,

            riskScore,

            virusTotal: {
                malicious,
                suspicious,
                harmless,
                undetected,
                status
            }

        });

    } catch (error) {

        console.error("ANALYSIS CHECK ERROR:", error.response?.data || error.message);

        return res.status(500).json({
            error: "Unable to retrieve the analysis. Please try again."
        });

    }

});


// =====================================
// API ROUTES
// =====================================

app.use("/api", router);


// =====================================
// SERVE WEBSITE
// =====================================

app.use(express.static(__dirname));


// =====================================
// START SERVER
// =====================================

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {

    console.log(`SAIF URL Checker running on port ${PORT}`);

});
