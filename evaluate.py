"""
evaluate.py
Evaluate Isolation Forest on CIC-IDS2017 CSV flow data.

Usage
-----
  python evaluate.py data/cic-ids2017/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
  python evaluate.py <attack_csv> [benign_csv]

If benign_csv is omitted, benign rows in attack_csv are used for training.
Default benign CSV: data/cic-ids2017/Monday-WorkingHours.pcap_ISCX.csv
"""
import sys
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report

# Columns available in every CIC-IDS2017 CSV
FEATURE_COLS = [
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Duration",
    "Total Length of Fwd Packets",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "SYN Flag Count",
    "Destination Port",
]
DEFAULT_BENIGN = "data/cic-ids2017/Monday-WorkingHours.pcap_ISCX.csv"


def load_csv(path):
    df = pd.read_csv(path, low_memory=False)
    # Strip leading/trailing spaces from column names (CIC CSVs have them)
    df.columns = df.columns.str.strip()
    return df


def prepare_features(df):
    X = df[FEATURE_COLS].copy()
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0)
    return X.values.astype(float)


def main(attack_path, benign_path=None):
    print(f"Loading attack CSV: {attack_path}")
    attack_df = load_csv(attack_path)

    # ── training data ─────────────────────────────────────────────
    if benign_path:
        print(f"Loading benign CSV: {benign_path}")
        benign_df = load_csv(benign_path)
    else:
        benign_mask = attack_df["Label"].str.strip().str.upper() == "BENIGN"
        benign_df   = attack_df[benign_mask]
        print(f"Using {len(benign_df):,} BENIGN rows from attack CSV for training.")

    X_train = prepare_features(benign_df)
    print(f"Training Isolation Forest on {len(X_train):,} benign flows …")
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    model.fit(X_train)

    # ── evaluation ────────────────────────────────────────────────
    labels_raw  = attack_df["Label"].str.strip()
    y_true      = (labels_raw.str.upper() != "BENIGN").astype(int)  # 1 = attack
    X_test      = prepare_features(attack_df)

    raw_preds   = model.predict(X_test)         # -1 anomaly, 1 normal
    y_pred      = (raw_preds == -1).astype(int) # 1 = anomaly (predicted attack)

    print("── Overall Performance ──────────────────────────────────────")
    print(classification_report(y_true, y_pred, target_names=["Benign", "Attack"]))

    # ── per attack type ───────────────────────────────────────────
    attack_types = labels_raw[y_true == 1].unique()
    print("── Per Attack-Type Detection Rate ──────────────────────────")
    for atype in sorted(attack_types):
        mask      = labels_raw == atype
        detected  = (y_pred[mask] == 1).sum()
        total     = mask.sum()
        rate      = detected / total * 100 if total else 0
        print(f"  {atype:40s}  {detected:5d}/{total:5d}  ({rate:.1f} %)")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python evaluate.py <attack_csv> [benign_csv]")
        sys.exit(1)
    attack  = sys.argv[1]
    benign  = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_BENIGN
    # Use default benign if it doesn't exist and no explicit arg given
    import os
    if not os.path.exists(benign) and len(sys.argv) == 2:
        benign = None
    main(attack, benign)