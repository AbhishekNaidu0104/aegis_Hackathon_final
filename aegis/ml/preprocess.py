import pandas as pd
import os

# ── Config ────────────────────────────────────────────────────
DATA_PATH = r"C:\Users\chait\Downloads\aegis_hackathon\aegis\data"

# CIC-IDS2017 label → numeric class
LABEL_ENCODE = {
    "BENIGN":                         0,
    "DDoS":                           1,
    "PortScan":                       2,
    "FTP-Patator":                    4,
    "SSH-Patator":                    5,
    "Web Attack \xe2\x80\x93 Brute Force": 6,
    "Web Attack – Brute Force":       6,
    "Web Attack \x96 Brute Force":    6,
    "Web Attack – XSS":               6,
    "Web Attack – Sql Injection":     6,
    "Infiltration":                   7,
    "Bot":                            8,
    "Heartbleed":                     9,
}

def encode_label(label):
    label = str(label).strip()
    # Brute force variants → class 3
    if "Brute Force" in label or "BruteForce" in label:
        return 3
    return LABEL_ENCODE.get(label, 1)  # unknown attacks → 1 (DDoS fallback)

# ── Load all CSVs ─────────────────────────────────────────────
files = [f for f in os.listdir(DATA_PATH) if f.endswith(".csv")]
print(f"Found {len(files)} CSV files")

df_list = []
for file in files:
    print(f"  Reading: {file}")
    temp = pd.read_csv(os.path.join(DATA_PATH, file), low_memory=False)
    df_list.append(temp)

df = pd.concat(df_list, ignore_index=True)
print(f"\nTotal rows (raw): {len(df):,}")

# ── Clean ─────────────────────────────────────────────────────
df.columns = df.columns.str.strip()
df.replace([float('inf'), float('-inf')], 0, inplace=True)
df.dropna(inplace=True)

# ── Encode labels (multi-class) ───────────────────────────────
print("\nLabel distribution (before encode):")
print(df['Label'].value_counts())

df['Label'] = df['Label'].apply(encode_label)

print("\nLabel distribution (after encode):")
print(df['Label'].value_counts())

# ── Select features ───────────────────────────────────────────
df = df.select_dtypes(include=['float64', 'int64'])
df = df.clip(-1e6, 1e6)

X = df.drop(columns=['Label'])
y = df['Label']

# ── Save ──────────────────────────────────────────────────────
out_dir = os.path.join(os.path.dirname(DATA_PATH), "ml")
os.makedirs(out_dir, exist_ok=True)

X.to_csv(os.path.join(out_dir, "X.csv"), index=False)
y.to_csv(os.path.join(out_dir, "y.csv"), index=False)

print(f"\n✅ Preprocessing done")
print(f"   X shape: {X.shape}")
print(f"   y shape: {y.shape}")
print(f"   Saved to: {out_dir}/")