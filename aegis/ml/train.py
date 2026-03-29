import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from xgboost import XGBClassifier
import joblib
import os

# ── Paths ─────────────────────────────────────────────────────
BASE = os.path.dirname(__file__)
X_PATH     = os.path.join(BASE, "../ml/X.csv")
Y_PATH     = os.path.join(BASE, "../ml/y.csv")
MODEL_PATH = os.path.join(BASE, "../ml/model.pkl")

# ── Load data ─────────────────────────────────────────────────
print("📂 Loading data...")
X = pd.read_csv(X_PATH)
y = pd.read_csv(Y_PATH).values.ravel()

print(f"   Samples : {len(X):,}")
print(f"   Features: {X.shape[1]}")
print(f"   Classes : {len(set(y))} unique labels")

# ── Split ─────────────────────────────────────────────────────
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# ── Train (multi-class) ───────────────────────────────────────
print("\n🏋️  Training XGBoost (multi-class)...")
model = XGBClassifier(
    n_estimators=100,
    max_depth=6,
    learning_rate=0.1,
    use_label_encoder=False,
    eval_metric="mlogloss",       # multi-class log loss
    objective="multi:softprob",   # outputs probabilities per class
    num_class=len(set(y)),
    n_jobs=-1,
    random_state=42,
)
model.fit(X_train, y_train, eval_set=[(X_test, y_test)], verbose=False)

# ── Evaluate ──────────────────────────────────────────────────
y_pred = model.predict(X_test)
acc = accuracy_score(y_test, y_pred)
print(f"\n✅ Accuracy: {acc * 100:.2f}%")
print("\n📊 Classification Report:")
print(classification_report(y_test, y_pred))

# ── Save ──────────────────────────────────────────────────────
joblib.dump(model, MODEL_PATH)
print(f"\n💾 Model saved → {MODEL_PATH}")