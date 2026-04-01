"""
Train phishing URL detection model.
Uses Random Forest + Gradient Boosting ensemble for best results.

Run this script once to generate model.pkl
Usage: python3 train_model.py
"""

import csv
import pickle
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, VotingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score

from utils import extract_features, features_to_vector

DATASET_PATH = os.path.join(os.path.dirname(__file__), "../dataset/urls.csv")


def load_dataset(csv_path: str):
    X, y = [], []
    skipped = 0
    with open(csv_path, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                features = extract_features(row["url"])
                vector = features_to_vector(features)
                X.append(vector)
                y.append(int(row["label"]))
            except Exception as e:
                skipped += 1

    print(f"Loaded {len(X)} samples ({skipped} skipped)")
    print(f"  Legitimate: {y.count(0)} | Phishing: {y.count(1)}")
    return np.array(X), np.array(y)


def train_and_evaluate(X, y):
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Ensemble: Random Forest + Gradient Boosting
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_split=3,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )

    gb = GradientBoostingClassifier(
        n_estimators=150,
        learning_rate=0.1,
        max_depth=5,
        random_state=42,
    )

    # Voting classifier for robust predictions
    ensemble = VotingClassifier(
        estimators=[("rf", rf), ("gb", gb)],
        voting="soft",
        weights=[2, 1],
    )

    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("model", ensemble),
    ])

    # Cross-validation
    cv_scores = cross_val_score(pipeline, X_train, y_train, cv=5, scoring="roc_auc")
    print(f"\nCross-validation ROC-AUC: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")

    # Train final model
    pipeline.fit(X_train, y_train)

    # Evaluation
    y_pred = pipeline.predict(X_test)
    y_prob = pipeline.predict_proba(X_test)[:, 1]

    print("\n=== Classification Report ===")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))

    print("=== Confusion Matrix ===")
    cm = confusion_matrix(y_test, y_pred)
    print(f"  TN={cm[0][0]}  FP={cm[0][1]}")
    print(f"  FN={cm[1][0]}  TP={cm[1][1]}")

    roc_auc = roc_auc_score(y_test, y_prob)
    print(f"\nROC-AUC Score: {roc_auc:.4f}")

    return pipeline


def get_feature_importance(pipeline, feature_names):
    """Extract feature importances from the Random Forest."""
    rf_model = pipeline.named_steps["model"].estimators_[0]
    importances = rf_model.feature_importances_
    ranked = sorted(zip(feature_names, importances), key=lambda x: x[1], reverse=True)
    print("\n=== Top Feature Importances ===")
    for name, imp in ranked[:10]:
        bar = "█" * int(imp * 50)
        print(f"  {name:<30} {imp:.4f}  {bar}")
    return ranked


if __name__ == "__main__":
    print("=== Phishing URL Detector — Model Training ===\n")

    print("Loading dataset...")
    X, y = load_dataset(DATASET_PATH)

    print("\nTraining ensemble model...")
    pipeline = train_and_evaluate(X, y)

    feature_names = [
        "url_length", "dot_count", "has_at_symbol", "has_hyphen",
        "is_https", "subdomain_count", "has_ip_address", "suspicious_keyword_count",
        "path_length", "query_param_count", "slash_count", "domain_length",
        "has_encoding", "domain_digit_ratio", "special_char_count", "domain_entropy",
        "has_redirect", "has_double_slash", "has_nonstandard_port", "suspicious_tld",
    ]
    get_feature_importance(pipeline, feature_names)

    # Save model
    model_path = os.path.join(os.path.dirname(__file__), "model.pkl")
    with open(model_path, "wb") as f:
        pickle.dump(pipeline, f)

    print(f"\n✓ Model saved to {model_path}")
    print("  Run 'python3 app.py' to start the API server.")
