
"""Evaluate Isolation Forest and analyze anomaly thresholds on CIC-IDS2017."""

import argparse
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    classification_report,
    precision_score,
    recall_score,
    f1_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

FEATURES = [
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Duration",
    "Total Length of Fwd Packets",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "SYN Flag Count",
    "Destination Port",
]


def load_csv(path):
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()

    missing = [c for c in FEATURES + ["Label"] if c not in df.columns]
    if missing:
        raise ValueError(f"{path} is missing columns: {missing}")

    df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=FEATURES + ["Label"])

    return df


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--train", required=True)
    parser.add_argument("--test", nargs="+", required=True)
    args = parser.parse_args()

    train_df = load_csv(args.train)
    benign = train_df[
        train_df["Label"].astype(str).str.strip().str.upper() == "BENIGN"
    ]

    if len(benign) < 20:
        raise ValueError("Not enough benign rows to split for validation.")

    # Split Monday benign traffic into model-fit and threshold-validation sets.
    fit_df, val_df = train_test_split(
        benign, test_size=0.20, random_state=42
    )

    # Scale features because packet counts, durations and rates have
    # very different numeric ranges.
    # Reduce skew in non-negative numeric features.
    def transform_features(df):
        result = df[FEATURES].copy()

        log_features = [
            "Total Fwd Packets",
            "Total Backward Packets",
            "Flow Duration",
            "Total Length of Fwd Packets",
            "Fwd Packets/s",
            "Bwd Packets/s",
            "SYN Flag Count",
        ]

        result[log_features] = np.log1p(
            result[log_features].clip(lower=0)
        )

        return result

    scaler = StandardScaler()

    X_fit = scaler.fit_transform(transform_features(fit_df))
    X_val = scaler.transform(transform_features(val_df))

    model = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=42,
    )
    model.fit(X_fit)

    # Higher decision scores are more normal. Flag scores below threshold.
    val_scores = model.decision_function(X_val)

    # Choose a threshold that flags approximately 5% of validation-benign
    # traffic, based on the observed validation score distribution.
    threshold = float(np.quantile(val_scores, 0.05))

    print(f"Validation rows: {len(val_df):,}")
    print(f"Selected anomaly threshold: {threshold:.6f}")
    print("\nThreshold comparison on benign validation data:")

    for pct in [1, 2, 5, 10, 15, 20]:
        candidate = float(np.quantile(val_scores, pct / 100))
        flagged = np.mean(val_scores < candidate) * 100
        print(
            f"Bottom {pct:2}% score threshold: "
            f"{candidate:.6f} | flagged: {flagged:.2f}%"
        )

    all_actual = []
    all_predicted = []

    for filename in args.test:
        test_df = load_csv(filename)

        X_test = scaler.transform(transform_features(test_df))
        scores = model.decision_function(X_test)

        actual = (
            test_df["Label"].astype(str).str.strip().str.upper() != "BENIGN"
        ).astype(int).to_numpy()

        # Compare the validation-selected threshold with default predict().
        predicted = (scores < threshold).astype(int)
        default_predicted = (model.predict(X_test) == -1).astype(int)

        print(f"\n=== {filename} ===")
        print("Validation-selected threshold:")
        print(classification_report(
            actual,
            predicted,
            labels=[0, 1],
            target_names=["BENIGN", "ATTACK"],
            zero_division=0,
        ))

        # Report detection rate for each individual attack type.
        labels = test_df["Label"].astype(str).str.strip().str.upper()

        print("\nDetection rate by traffic type:")
        for label in sorted(labels.unique()):
            mask = labels == label
            detected = int(predicted[mask.to_numpy()].sum())
            total = int(mask.sum())
            rate = detected / total * 100 if total else 0

            print(
                f"{label}: {rate:.2f}% detected "
                f"({detected}/{total})"
            )

        print("Default Isolation Forest threshold:")
        precision = precision_score(actual, default_predicted, zero_division=0)
        recall = recall_score(actual, default_predicted, zero_division=0)
        f1 = f1_score(actual, default_predicted, zero_division=0)

        print(f"Precision: {precision:.4f}")
        print(f"Recall:    {recall:.4f}")
        print(f"F1-score:  {f1:.4f}")

        all_actual.extend(actual.tolist())
        all_predicted.extend(predicted.tolist())

    print("\n=== Overall: Validation-selected threshold ===")
    print(classification_report(
        all_actual,
        all_predicted,
        labels=[0, 1],
        target_names=["BENIGN", "ATTACK"],
        zero_division=0,
    ))


if __name__ == "__main__":
    main()
