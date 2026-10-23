
"""Binary Random Forest baseline for CIC-IDS2017."""
import argparse
import numpy as np
import pandas as pd
from sklearn.metrics import precision_score, recall_score, f1_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, precision_recall_curve
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

FEATURES = [
    "Total Fwd Packets", "Total Backward Packets", "Flow Duration",
    "Total Length of Fwd Packets", "Fwd Packets/s", "Bwd Packets/s",
    "SYN Flag Count", "Destination Port",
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
    df = df.dropna(subset=FEATURES + ["Label"])
    df["Label"] = df["Label"].astype(str).str.strip().str.upper()
    df["Target"] = (df["Label"] != "BENIGN").astype(int)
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

    train_df = pd.concat([load_csv(p) for p in args.train], ignore_index=True)
    print("Training labels:\n", train_df["Label"].value_counts())

    fit_df, val_df = train_test_split(
        train_df, test_size=0.20, random_state=42,
        stratify=train_df["Target"],
    )

    scaler = StandardScaler()
    X_fit = scaler.fit_transform(transform(fit_df))
    X_val = scaler.transform(transform(val_df))

    model = RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_fit, fit_df["Target"])

    val_scores = model.predict_proba(X_val)[:, 1]
    precision, recall, thresholds = precision_recall_curve(
        val_df["Target"], val_scores
    )
    # Choose the threshold with the best F1 on validation data only.
    f1 = 2 * precision[:-1] * recall[:-1] / (
        precision[:-1] + recall[:-1] + 1e-12
    )
    threshold = float(thresholds[np.argmax(f1)]) if len(thresholds) else 0.5
    print(f"\nValidation-selected threshold: {threshold:.4f}")
    print("\nValidation report:")
    print(classification_report(
        val_df["Target"], (val_scores >= threshold).astype(int),
        labels=[0, 1], target_names=["BENIGN", "ATTACK"], zero_division=0,
    ))

    print("\nFeature importance:")
    for name, importance in sorted(
        zip(FEATURES, model.feature_importances_),
        key=lambda item: item[1], reverse=True,
    ):
        print(f"{name}: {importance:.4f}")

    for filename in args.test:
        test_df = load_csv(filename)
        scores = model.predict_proba(scaler.transform(transform(test_df)))[:, 1]
        print("\nAttack probability distribution:")
        print(pd.Series(scores).describe(percentiles=[0.5, 0.9, 0.95, 0.99, 0.999]))

        print("\nMean attack probability by true label:")
        print(pd.Series(scores).groupby(test_df["Target"].to_numpy()).mean())
        predicted = (scores >= threshold).astype(int)
        from sklearn.metrics import precision_score, recall_score, f1_score

        print("\nThreshold diagnostic (not for final evaluation):")
        for t in [0.01, 0.05, 0.10, 0.20, 0.30, 0.50, 0.763]:
            p = (scores >= t).astype(int)
            print(
                f"Threshold={t:.3f} | "
                f"Precision={precision_score(test_df['Target'], p, zero_division=0):.3f} | "
                f"Recall={recall_score(test_df['Target'], p, zero_division=0):.3f} | "
                f"F1={f1_score(test_df['Target'], p, zero_division=0):.3f}"
            )
        print("\nPrediction counts (0=BENIGN, 1=ATTACK):")
        print(pd.Series(predicted).value_counts().sort_index())

        print("\nDestination Port comparison:")
        print("Training:")
        print(train_df["Destination Port"].describe())
        print("Test:")
        print(test_df["Destination Port"].describe())

        print(f"\n=== Final test: {filename} ===")
        print(classification_report(
            test_df["Target"], predicted,
            labels=[0, 1], target_names=["BENIGN", "ATTACK"],
            zero_division=0,
        ))
        attacks = test_df["Target"].to_numpy() == 1
        if attacks.any():
            print(f"Attack detection rate: {predicted[attacks].mean() * 100:.2f}%")
            print("Detection rate by attack type:")
            for label in sorted(test_df.loc[attacks, "Label"].unique()):
                mask = test_df["Label"] == label
                detected = int(predicted[mask.to_numpy()].sum())
                total = int(mask.sum())
                print(f"{label}: {detected / total * 100:.2f}% ({detected}/{total})")


if __name__ == "__main__":
    main()
