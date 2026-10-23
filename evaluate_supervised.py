
"""Supervised Random Forest baseline for CIC-IDS2017."""

import argparse
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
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

    df["Label"] = (
        df["Label"].astype(str).str.strip().str.upper()
    )
    df["Target"] = df["Label"]

    return df


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--train", nargs="+", required=True)
    parser.add_argument("--test", nargs="+", required=True)
    args = parser.parse_args()

    train_df = pd.concat(
        [load_csv(path) for path in args.train],
        ignore_index=True,
    )
    print("\n=== Training label distribution ===")
    print(train_df["Label"].value_counts().head(20))

    print("\n=== Multiclass target distribution ===")
    print(train_df["Target"].value_counts())

    # Train on the supplied training days.
    # Thursday will be evaluated separately when supplied as a test file.
    fit_df = train_df

    # Log-transform skewed non-negative features consistently.
    log_features = [
        "Total Fwd Packets",
        "Total Backward Packets",
        "Flow Duration",
        "Total Length of Fwd Packets",
        "Fwd Packets/s",
        "Bwd Packets/s",
        "SYN Flag Count",
    ]

    def transform(df):
        X = df[FEATURES].copy()
        X[log_features] = np.log1p(X[log_features].clip(lower=0))
        return X

    scaler = StandardScaler()
    X_fit = scaler.fit_transform(transform(fit_df))

    model = RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_fit, fit_df["Target"])
    print("\n=== Feature importance ===")
    for name, importance in sorted(
        zip(FEATURES, model.feature_importances_),
        key=lambda item: item[1],
        reverse=True,
    ):
        print(f"{name}: {importance:.4f}")


    # Evaluate only after model fitting and validation are complete.
    for filename in args.test:
        test_df = load_csv(filename)
        X_test = scaler.transform(transform(test_df))
        predicted = model.predict(X_test)

        print(f"\n=== Test: {filename} ===")
        print("\n=== Multiclass classification report ===")
        print(classification_report(
            test_df["Target"],
            predicted,
            zero_division=0,
        ))

if __name__ == "__main__":
    main()
