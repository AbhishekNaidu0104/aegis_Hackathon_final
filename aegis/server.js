require("dotenv").config();
const express = require("express");
const cors = require("cors");
const { spawn } = require("child_process");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static("public"));

const OLLAMA_URL = process.env.OLLAMA_URL || "http://localhost:11434";
const MODEL = process.env.MODEL || "phi3";

// =======================
// 📦 HISTORICAL INCIDENT DATABASE
// =======================
const INCIDENT_DB = [
  {
    id: "INC-2024-0001",
    type: "DDoS",
    severity: "HIGH",
    mitre: ["T1498", "T1499"],
    tactic: "Impact",
    timestamp: "2024-01-15T08:23:00Z",
    resolved: true,
    target: "SWIFT Gateway",
    description: "Volumetric DDoS targeting SWIFT payment gateway",
  },
  {
    id: "INC-2024-0002",
    type: "PortScan",
    severity: "MEDIUM",
    mitre: ["T1046"],
    tactic: "Discovery",
    timestamp: "2024-02-03T14:10:00Z",
    resolved: true,
    target: "Internal Network",
    description: "Reconnaissance port scan across internal subnet",
  },
  {
    id: "INC-2024-0003",
    type: "BruteForce",
    severity: "HIGH",
    mitre: ["T1110"],
    tactic: "Credential Access",
    timestamp: "2024-03-22T02:47:00Z",
    resolved: false,
    target: "Admin Portal",
    description: "Brute force credential stuffing on admin login",
  },
  {
    id: "INC-2024-0004",
    type: "SQLInjection",
    severity: "CRITICAL",
    mitre: ["T1190"],
    tactic: "Initial Access",
    timestamp: "2024-04-11T11:05:00Z",
    resolved: true,
    target: "Customer DB API",
    description: "SQL injection attempt on REST API endpoint",
  },
  {
    id: "INC-2024-0005",
    type: "Infiltration",
    severity: "CRITICAL",
    mitre: ["T1071", "T1041"],
    tactic: "Exfiltration",
    timestamp: "2024-05-09T19:30:00Z",
    resolved: false,
    target: "Core Banking",
    description: "Data exfiltration via C2 channel from core banking",
  },
];

// =======================
// 🗺️ NETWORK TOPOLOGY
// =======================
const NETWORK_TOPOLOGY = {
  nodes: [
    { id: "internet", label: "Internet", type: "external", risk: "HIGH" },
    { id: "waf", label: "WAF / Firewall", type: "perimeter", risk: "MEDIUM" },
    { id: "dmz", label: "DMZ", type: "zone", risk: "MEDIUM" },
    {
      id: "swift_gw",
      label: "SWIFT Gateway",
      type: "critical",
      risk: "CRITICAL",
    },
    { id: "core_bank", label: "Core Banking", type: "critical", risk: "HIGH" },
    { id: "admin", label: "Admin Portal", type: "internal", risk: "HIGH" },
    { id: "customer_db", label: "Customer DB", type: "data", risk: "CRITICAL" },
    { id: "siem", label: "SIEM / SOC", type: "monitoring", risk: "LOW" },
  ],
  edges: [
    { from: "internet", to: "waf" },
    { from: "waf", to: "dmz" },
    { from: "dmz", to: "swift_gw" },
    { from: "dmz", to: "admin" },
    { from: "swift_gw", to: "core_bank" },
    { from: "core_bank", to: "customer_db" },
    { from: "siem", to: "core_bank" },
    { from: "siem", to: "swift_gw" },
  ],
};

// =======================
// 🔓 VULNERABILITY DATABASE
// =======================
const VULN_DB = [
  {
    cve: "CVE-2024-1234",
    cvss: 9.8,
    component: "SWIFT Gateway",
    description: "Remote code execution via malformed SWIFT message",
    patch: "Upgrade to SWIFT 3.2.1",
    priority: "CRITICAL",
    mitre: "T1190",
  },
  {
    cve: "CVE-2023-5678",
    cvss: 7.5,
    component: "WAF",
    description: "WAF bypass via HTTP request smuggling",
    patch: "Apply vendor patch WAF-2023-Q4",
    priority: "HIGH",
    mitre: "T1190",
  },
  {
    cve: "CVE-2024-9012",
    cvss: 8.1,
    component: "Admin Portal",
    description: "Authentication bypass via JWT token manipulation",
    patch: "Rotate JWT secrets, upgrade auth library",
    priority: "HIGH",
    mitre: "T1078",
  },
  {
    cve: "CVE-2023-3456",
    cvss: 6.5,
    component: "Core Banking API",
    description: "SQL injection in transaction query endpoint",
    patch: "Parameterize all DB queries",
    priority: "MEDIUM",
    mitre: "T1190",
  },
];

// =======================
// 🎯 MITRE ATT&CK MAPPING
// =======================
const MITRE_MAP = {
  DDoS: {
    id: "T1498",
    tactic: "Impact",
    technique: "Network Denial of Service",
  },
  PortScan: {
    id: "T1046",
    tactic: "Discovery",
    technique: "Network Service Scanning",
  },
  BruteForce: {
    id: "T1110",
    tactic: "Credential Access",
    technique: "Brute Force",
  },
  Infiltration: {
    id: "T1071",
    tactic: "Command & Control",
    technique: "Application Layer Protocol",
  },
  SQLInjection: {
    id: "T1190",
    tactic: "Initial Access",
    technique: "Exploit Public-Facing Application",
  },
  WebAttack: {
    id: "T1190",
    tactic: "Initial Access",
    technique: "Exploit Public-Facing Application",
  },
  Botnet: {
    id: "T1583",
    tactic: "Resource Development",
    technique: "Acquire Infrastructure",
  },
  FTPPatator: {
    id: "T1110",
    tactic: "Credential Access",
    technique: "Brute Force: Password Spraying",
  },
  SSHPatator: {
    id: "T1110",
    tactic: "Credential Access",
    technique: "Brute Force: Password Spraying",
  },
  Heartbleed: {
    id: "T1190",
    tactic: "Initial Access",
    technique: "Exploit Public-Facing Application",
  },
  BENIGN: { id: "N/A", tactic: "None", technique: "No malicious activity" },
};

// =======================
// 🤖 CALL OLLAMA (phi3)
// =======================
async function callAI(prompt, systemPrompt = "") {
  try {
    const fullPrompt = systemPrompt
      ? `${systemPrompt}\n\nUser: ${prompt}\nAssistant:`
      : prompt;

    const response = await fetch(`${OLLAMA_URL}/api/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: MODEL,
        prompt: fullPrompt,
        stream: false,
        options: { temperature: 0.3, num_predict: 800 },
      }),
    });

    const data = await response.json();
    return data.response || "No AI response";
  } catch (err) {
    console.error("Ollama error:", err.message);
    return "❌ Ollama not reachable. Make sure `ollama run phi3` is active.";
  }
}

// =======================
// 🧠 ML PREDICTION
// =======================
function runML(data) {
  return new Promise((resolve, reject) => {
    const py = spawn("python", ["ml/predict.py", JSON.stringify(data)]);
    let result = "";
    let errOut = "";

    py.stdout.on("data", (d) => {
      result += d.toString();
    });
    py.stderr.on("data", (d) => {
      errOut += d.toString();
    });

    py.on("close", (code) => {
      try {
        resolve(JSON.parse(result.trim()));
      } catch (e) {
        resolve({
          attack: 0,
          risk: "LOW",
          confidence: 0,
          attack_type: "BENIGN",
          error: errOut,
        });
      }
    });
  });
}

// =======================
// 🚀 PREDICT + GENAI (enhanced)
// =======================
app.post("/api/predict", async (req, res) => {
  try {
    const sample = req.body;
    const mlResult = await runML(sample);

    const attackType =
      mlResult.attack_type || (mlResult.attack ? "Unknown" : "BENIGN");
    const mitre = MITRE_MAP[attackType] || MITRE_MAP["BENIGN"];
    const confidence = mlResult.confidence || (mlResult.attack ? 87 : 99);

    // Find similar historical incidents
    const relatedIncidents = INCIDENT_DB.filter(
      (i) =>
        i.type === attackType || (mlResult.attack && i.severity === "HIGH"),
    ).slice(0, 2);

    // Find related vulns
    const relatedVulns = VULN_DB.filter((v) => v.mitre === mitre.id).slice(
      0,
      2,
    );

    const systemPrompt = `You are AEGIS, an expert cybersecurity AI for a bank.
Respond in structured JSON only. No prose outside JSON.`;

    const aiPrompt = `Analyze this ML-detected threat and respond ONLY in JSON:
{
  "summary": "one sentence summary",
  "attack_explanation": "what this attack does",
  "why_it_happens": "root cause",
  "prevention_steps": ["step1", "step2", "step3"],
  "immediate_actions": ["action1", "action2"],
  "risk_score": <number 0-100>,
  "affected_systems": ["system1", "system2"]
}

ML Result: risk=${mlResult.risk}, attack_type=${attackType}, confidence=${confidence}%
MITRE: ${mitre.id} — ${mitre.technique} (${mitre.tactic})`;

    const aiRaw = await callAI(aiPrompt, systemPrompt);
    let aiParsed = {};
    try {
      const jsonMatch = aiRaw.match(/\{[\s\S]*\}/);
      aiParsed = jsonMatch ? JSON.parse(jsonMatch[0]) : { summary: aiRaw };
    } catch {
      aiParsed = { summary: aiRaw };
    }

    res.json({
      ml: {
        ...mlResult,
        attack_type: attackType,
        confidence: confidence,
      },
      mitre,
      ai: aiParsed,
      related_incidents: relatedIncidents,
      related_vulnerabilities: relatedVulns,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Prediction failed", detail: err.message });
  }
});

// =======================
// 📋 PLAYBOOK (structured)
// =======================
app.post("/api/playbook", async (req, res) => {
  const { incident_type = "generic cyber attack", severity = "HIGH" } =
    req.body;

  const prompt = `Generate a cyber incident response playbook for a bank.
Incident: ${incident_type}, Severity: ${severity}
Respond ONLY in JSON:
{
  "playbook_id": "PB-<random 4 digits>",
  "title": "...",
  "severity": "${severity}",
  "phases": [
    { "phase": "Detection", "steps": ["..."] },
    { "phase": "Containment", "steps": ["..."] },
    { "phase": "Eradication", "steps": ["..."] },
    { "phase": "Recovery", "steps": ["..."] },
    { "phase": "Lessons Learned", "steps": ["..."] }
  ],
  "estimated_resolution_hours": <number>,
  "escalation_contacts": ["SOC Lead", "CISO", "RBI CERT-In"]
}`;

  const raw = await callAI(prompt);
  let result = {};
  try {
    const m = raw.match(/\{[\s\S]*\}/);
    result = m ? JSON.parse(m[0]) : { raw };
  } catch {
    result = { raw };
  }

  res.json({ result });
});

// =======================
// 🔍 ROOT CAUSE ANALYSIS
// =======================
app.post("/api/rca", async (req, res) => {
  const { incident_id, description = "" } = req.body;
  const incident = INCIDENT_DB.find((i) => i.id === incident_id) || null;

  const prompt = `Perform root cause analysis for this bank cyber incident.
${incident ? `Incident: ${JSON.stringify(incident)}` : `Description: ${description}`}
Respond ONLY in JSON:
{
  "incident_id": "${incident_id || "N/A"}",
  "root_cause": "...",
  "contributing_factors": ["..."],
  "attack_chain": ["step1", "step2", "step3"],
  "mitre_techniques": ["T1xxx"],
  "gaps_identified": ["gap1", "gap2"],
  "remediation": ["fix1", "fix2"],
  "recurrence_probability": "<LOW|MEDIUM|HIGH>"
}`;

  const raw = await callAI(prompt);
  let result = {};
  try {
    const m = raw.match(/\{[\s\S]*\}/);
    result = m ? JSON.parse(m[0]) : { raw };
  } catch {
    result = { raw };
  }

  res.json({ result, source_incident: incident });
});

// =======================
// 🔴 RED TEAM SIMULATION
// =======================
app.post("/api/simulate", async (req, res) => {
  const { actor = "APT-41", target = "SWIFT Gateway" } = req.body;

  const prompt = `Simulate a full cyber kill chain for threat actor ${actor} targeting ${target} in a bank.
Respond ONLY in JSON:
{
  "actor": "${actor}",
  "target": "${target}",
  "kill_chain": [
    { "phase": "Reconnaissance", "technique": "...", "mitre": "Txxx", "success_probability": <0-100> },
    { "phase": "Initial Access",  "technique": "...", "mitre": "Txxx", "success_probability": <0-100> },
    { "phase": "Execution",       "technique": "...", "mitre": "Txxx", "success_probability": <0-100> },
    { "phase": "Persistence",     "technique": "...", "mitre": "Txxx", "success_probability": <0-100> },
    { "phase": "Lateral Movement","technique": "...", "mitre": "Txxx", "success_probability": <0-100> },
    { "phase": "Exfiltration",    "technique": "...", "mitre": "Txxx", "success_probability": <0-100> }
  ],
  "defensive_gaps": ["gap1", "gap2"],
  "recommended_controls": ["control1", "control2"],
  "overall_breach_probability": <0-100>
}`;

  const raw = await callAI(prompt);
  let result = {};
  try {
    const m = raw.match(/\{[\s\S]*\}/);
    result = m ? JSON.parse(m[0]) : { raw };
  } catch {
    result = { raw };
  }

  res.json({ result });
});

// =======================
// 💬 AI ANALYST CHAT
// =======================
app.post("/api/chat", async (req, res) => {
  const { message } = req.body;
  const system = `You are AEGIS, an expert AI cybersecurity analyst for a bank.
You have access to: incident history, network topology, vulnerability data, MITRE ATT&CK framework.
Give concise, expert answers. Use bullet points. Always relate to banking context.`;

  const ai = await callAI(message, system);
  res.json({ result: ai });
});

// =======================
// 📊 INCIDENTS (historical DB)
// =======================
app.get("/api/incidents", (req, res) => {
  res.json({ incidents: INCIDENT_DB, total: INCIDENT_DB.length });
});

// =======================
// 🗺️ NETWORK TOPOLOGY
// =======================
app.get("/api/topology", (req, res) => {
  res.json(NETWORK_TOPOLOGY);
});

// =======================
// 🔓 VULNERABILITIES + PATCH PRIORITIZATION
// =======================
app.get("/api/vulnerabilities", (req, res) => {
  const sorted = [...VULN_DB].sort((a, b) => b.cvss - a.cvss);
  res.json({
    vulnerabilities: sorted,
    patch_priority: sorted.map((v, i) => ({
      rank: i + 1,
      cve: v.cve,
      component: v.component,
      cvss: v.cvss,
      priority: v.priority,
      patch: v.patch,
    })),
  });
});

// =======================
// 📡 THREAT INTELLIGENCE FEED
// =======================
app.get("/api/threat-intel", (req, res) => {
  res.json({
    feeds: [
      {
        source: "CERT-In",
        type: "Advisory",
        title: "APT-41 targeting Indian banking SWIFT systems",
        severity: "CRITICAL",
        date: "2024-06-01",
      },
      {
        source: "RBI CSCRF",
        type: "Compliance",
        title: "Mandatory patch for CBS vendors by Q3 2024",
        severity: "HIGH",
        date: "2024-05-28",
      },
      {
        source: "MITRE",
        type: "TTPs",
        title: "New T1498.002 variant in banking sector",
        severity: "HIGH",
        date: "2024-05-20",
      },
      {
        source: "ISAC-Banking",
        type: "IOC",
        title: "New C2 IPs associated with LockBit affiliate",
        severity: "MEDIUM",
        date: "2024-05-15",
      },
    ],
    iocs: [
      {
        type: "IP",
        value: "185.220.101.45",
        threat: "C2 Server",
        confidence: 92,
      },
      {
        type: "Domain",
        value: "swift-update-portal.ru",
        threat: "Phishing",
        confidence: 97,
      },
      {
        type: "Hash",
        value: "a3f1bc...d9e2",
        threat: "Ransomware dropper",
        confidence: 88,
      },
    ],
    updated: new Date().toISOString(),
  });
});

// =======================
// 🏥 HEALTH CHECK
// =======================
app.get("/api/health", async (req, res) => {
  let ollamaOk = false;
  try {
    const r = await fetch(`${OLLAMA_URL}/api/tags`);
    ollamaOk = r.ok;
  } catch {}

  res.json({
    status: "ok",
    ollama: ollamaOk ? "connected" : "unreachable",
    model: MODEL,
    timestamp: new Date().toISOString(),
  });
});

// =======================
app.listen(PORT, () => {
  console.log(`🛡️  AEGIS running: http://localhost:${PORT}`);
  console.log(`🤖  AI Model: ${MODEL} @ ${OLLAMA_URL}`);
});
