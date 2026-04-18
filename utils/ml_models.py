"""
ML Model Utilities — Train and persist detection models.
Used by Agent 2.
"""

import numpy as np
import os
import pickle
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import LabelEncoder

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
RF_MODEL_PATH = os.path.join(MODEL_DIR, "rf_classifier.pkl")
IF_MODEL_PATH = os.path.join(MODEL_DIR, "isolation_forest.pkl")
ENCODER_PATH = os.path.join(MODEL_DIR, "label_encoder.pkl")

os.makedirs(MODEL_DIR, exist_ok=True)


def generate_training_data(n_samples=5000):
    """
    Synthesize training data for ML models.
    Features: [bytes_sent, bytes_recv, duration_ms, dst_port, src_port,
               failed_count, unique_dst_count, beacon_regularity, is_external]
    """
    np.random.seed(42)
    X, y = [], []

    # Benign traffic (60%)
    n_benign = int(n_samples * 0.6)
    for _ in range(n_benign):
        X.append([
            np.random.randint(100, 10000),        # bytes_sent
            np.random.randint(200, 50000),         # bytes_recv
            np.random.randint(10, 3000),           # duration_ms
            np.random.choice([80, 443, 53, 8080]), # dst_port
            np.random.randint(49152, 65535),       # src_port
            0,                                      # failed_count
            np.random.randint(1, 3),               # unique_dst_count
            0,                                      # beacon_regularity
            np.random.choice([0, 1])               # is_external
        ])
        y.append("benign")

    # Brute Force (10%)
    n_bf = int(n_samples * 0.1)
    for _ in range(n_bf):
        X.append([
            np.random.randint(200, 600),
            np.random.randint(50, 300),
            np.random.randint(50, 400),
            22,
            np.random.randint(49152, 65535),
            np.random.randint(10, 50),  # high failed_count
            1,
            0,
            1
        ])
        y.append("brute_force")

    # C2 Beacon (10%)
    n_c2 = int(n_samples * 0.1)
    for _ in range(n_c2):
        X.append([
            np.random.randint(200, 900),
            np.random.randint(50, 500),
            np.random.randint(100, 600),
            np.random.choice([443, 80, 8443]),
            np.random.randint(49152, 65535),
            0,
            1,
            np.random.uniform(0.7, 1.0),  # high beacon_regularity
            1
        ])
        y.append("c2_beacon")

    # Lateral Movement (10%)
    n_lat = int(n_samples * 0.1)
    for _ in range(n_lat):
        X.append([
            np.random.randint(500, 5000),
            np.random.randint(100, 3000),
            np.random.randint(50, 1500),
            np.random.choice([445, 3389, 22, 5985]),
            np.random.randint(49152, 65535),
            0,
            np.random.randint(3, 15),  # high unique_dst_count
            0,
            0   # internal
        ])
        y.append("lateral_movement")

    # Exfiltration (10%)
    n_exfil = int(n_samples * 0.1)
    for _ in range(n_exfil):
        X.append([
            np.random.randint(50_000_000, 500_000_000),  # very large bytes_sent
            np.random.randint(1000, 10000),
            np.random.randint(30000, 300000),
            np.random.choice([443, 21, 53]),
            np.random.randint(49152, 65535),
            0,
            1,
            0,
            1
        ])
        y.append("exfiltration")

    return np.array(X, dtype=float), np.array(y)


def train_models():
    """Train Random Forest classifier and Isolation Forest anomaly detector."""
    print("[MLUtils] Training models...")
    X, y = generate_training_data(8000)

    # Label encode
    le = LabelEncoder()
    y_encoded = le.fit_transform(y)

    # Random Forest Classifier
    rf = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        random_state=42,
        n_jobs=-1
    )
    rf.fit(X, y_encoded)

    # Isolation Forest — only on benign data for anomaly scoring
    benign_mask = y == "benign"
    iso = IsolationForest(
        n_estimators=100,
        contamination=0.1,
        random_state=42
    )
    iso.fit(X[benign_mask])

    # Persist
    with open(RF_MODEL_PATH, "wb") as f:
        pickle.dump(rf, f)
    with open(IF_MODEL_PATH, "wb") as f:
        pickle.dump(iso, f)
    with open(ENCODER_PATH, "wb") as f:
        pickle.dump(le, f)

    print(f"[MLUtils] Models saved to {MODEL_DIR}")
    return rf, iso, le


def load_models():
    """Load persisted models, training if not found."""
    if not all(os.path.exists(p) for p in [RF_MODEL_PATH, IF_MODEL_PATH, ENCODER_PATH]):
        return train_models()

    with open(RF_MODEL_PATH, "rb") as f:
        rf = pickle.load(f)
    with open(IF_MODEL_PATH, "rb") as f:
        iso = pickle.load(f)
    with open(ENCODER_PATH, "rb") as f:
        le = pickle.load(f)

    print("[MLUtils] Models loaded from disk")
    return rf, iso, le


if __name__ == "__main__":
    rf, iso, le = train_models()
    print(f"Classes: {le.classes_}")

    # Quick accuracy test
    X_test, y_test = generate_training_data(500)
    y_enc = le.transform(y_test)
    preds = rf.predict(X_test)
    acc = (preds == y_enc).mean()
    print(f"RF Accuracy: {acc:.2%}")
