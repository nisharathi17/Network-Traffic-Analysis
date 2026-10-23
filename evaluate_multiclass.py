
"""Multiclass Random Forest evaluation for CIC-IDS2017."""

import argparse
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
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

LOG_FEATURES = FEATURES[:-1]


def load_csv(path):
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()

    missing = [c for c in FEATURES + ["Label"] if c not in df.columns]
    if missing:
        raise ValueError(f"{path} is missing columns: {missing}")

    df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=FEATURES + ["Label"]).copy()

    df["Label"] = df["Label"].astype(str).str.strip().str.upper()
    df["Label"] = df["Label"].str.replace("�", "-", regex=False)
    return df


def transform(df):
    X = df[FEATURES].copy()
    X[LOG_FEATURES] = np.log1p(X[LOG_FEATURES].clip(lower=0))
    return X


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--train", nargs="+", required=True)
    parser.add_argument("--test", nargs="+", required=True)
    args = parser.parse_args()

    train_df = pd.concat(
        [load_csv(path) for path in args.train],
        ignore_index=True,
    )

    print("Training label counts:")
    print(train_df["Label"].value_counts())

    scaler = StandardScaler()
    X_train = scaler.fit_transform(transform(train_df))
    y_train = train_df["Label"]

    model = RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    print("\nModel classes:")
    print(model.classes_)

    for filename in args.test:
        test_df = load_csv(filename)
        X_test = scaler.transform(transform(test_df))
        y_test = test_df["Label"]
        predictions = model.predict(X_test)

        print(f"\n=== Test: {filename} ===")
        print(classification_report(
            y_test,
            predictions,
            labels=model.classes_,
            zero_division=0,
        ))

        print("Confusion matrix:")
        print(pd.DataFrame(
            confusion_matrix(y_test, predictions, labels=model.classes_),
            index=[f"Actual: {c}" for c in model.classes_],
            columns=[f"Predicted: {c}" for c in model.classes_],
        ))

        print("\nPer-attack detection rate:")
        for label in sorted(y_test[y_test != "BENIGN"].unique()):
            mask = y_test == label
            detected = int((predictions[mask.to_numpy()] == label).sum())
            total = int(mask.sum())
            print(
                f"{label}: {detected / total * 100:.2f}% "
                f"({detected}/{total})"
            )


if __name__ == "__main__":
    main()
