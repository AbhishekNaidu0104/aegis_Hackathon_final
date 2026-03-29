import sys
import pandas as pd
import joblib
import json
import numpy as np
import os

# ── Load model ──────────────────────────────────────────────
MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")
model = joblib.load(MODEL_PATH)

# ── CIC-IDS2017 label mapping ────────────────────────────────
# Maps numeric class → human-readable attack type
LABEL_MAP = {
    0: "BENIGN",
    1: "DDoS",
    2: "PortScan",
    3: "BruteForce",
    4: "FTPPatator",
    5: "SSHPatator",
    6: "WebAttack",
    7: "Infiltration",
    8: "Botnet",
    9: "Heartbleed",
}

SEVERITY_MAP = {
    "BENIGN":      "NONE",
    "DDoS":        "HIGH",
    "PortScan":    "MEDIUM",
    "BruteForce":  "HIGH",
    "FTPPatator":  "MEDIUM",
    "SSHPatator":  "MEDIUM",
    "WebAttack":   "HIGH",
    "Infiltration":"CRITICAL",
    "Botnet":      "CRITICAL",
    "Heartbleed":  "CRITICAL",
}

MITRE_MAP = {
    "BENIGN":      "N/A",
    "DDoS":        "T1498",
    "PortScan":    "T1046",
    "BruteForce":  "T1110",
    "FTPPatator":  "T1110",
    "SSHPatator":  "T1110",
    "WebAttack":   "T1190",
    "Infiltration":"T1071",
    "Botnet":      "T1583",
    "Heartbleed":  "T1190",
}

# ── Parse input ───────────────────────────────────────────────
input_json = sys.argv[1]
data = json.loads(input_json)

df = pd.DataFrame([data])

# Replace inf / NaN (same as preprocess)
df.replace([float('inf'), float('-inf')], 0, inplace=True)
df.fillna(0, inplace=True)
df = df.clip(-1e6, 1e6)

# ── Predict ───────────────────────────────────────────────────
prediction = model.predict(df)[0]
pred_int = int(prediction)

# Confidence via predict_proba (if available)
confidence = 85  # default fallback
try:
    proba = model.predict_proba(df)[0]
    confidence = round(float(np.max(proba)) * 100, 1)
except Exception:
    pass

attack_type = LABEL_MAP.get(pred_int, "Unknown")
severity    = SEVERITY_MAP.get(attack_type, "UNKNOWN")
mitre       = MITRE_MAP.get(attack_type, "N/A")
is_attack   = 0 if attack_type == "BENIGN" else 1

result = {
    "attack":      is_attack,
    "risk":        "LOW" if attack_type == "BENIGN" else ("MEDIUM" if severity == "MEDIUM" else "HIGH"),
    "severity":    severity,
    "attack_type": attack_type,
    "confidence":  confidence,
    "mitre_id":    mitre,
    "label_raw":   pred_int,
}

print(json.dumps(result))