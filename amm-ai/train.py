#!/usr/bin/env python3
"""Train reproducible baseline and six-class AMM-Pot models from synthetic data."""
from __future__ import annotations

import json
import os
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split

FEATURES = [
    "req_rate_per_sec",
    "inter_arrival_std",
    "read_write_ratio",
    "unique_func_codes",
    "address_sequentiality_score",
    "max_setpoint_deviation",
    "hmi_failed_logins",
    "honey_token_triggered",
    "protocol_switch_count",
    "physics_alarm_triggered",
    "unique_services",
    "event_count",
    "ftp_failed_logins",
    "ftp_honey_token_logins",
    "ftp_file_retrievals",
    "ftp_credential_retrievals",
]
CLASSES = [
    "Normal_Plant_Baseline",
    "Port_Scan_Recon",
    "Modbus_Enumeration",
    "Unauthorized_Control_Write",
    "HMI_Credential_Attack",
    "ICS_Flood_DoS",
    "FTP_Credential_Harvesting",
]


def generate_examples(seed: int = 20261213, per_class: int = 600) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    rows: list[np.ndarray] = []
    labels: list[int] = []
    for label, name in enumerate(CLASSES):
        for _ in range(per_class):
            rate = rng.lognormal(mean=-0.5, sigma=0.45)
            interval_std = rng.uniform(0.08, 1.2)
            read_write = rng.uniform(2.0, 12.0)
            function_codes = rng.integers(1, 3)
            sequential = rng.uniform(0.0, 0.25)
            deviation = rng.uniform(0.0, 0.08)
            failed = 0
            honey = 0
            switches = rng.integers(0, 2)
            alarm = 0
            services = rng.integers(1, 3)
            count = rng.integers(3, 11)
            ftp_failed = 0
            ftp_honey = 0
            ftp_retrievals = 0
            ftp_credentials = 0

            if name == "Port_Scan_Recon":
                rate = rng.uniform(1.5, 16.0)
                interval_std = rng.uniform(0.005, 0.25)
                services = rng.integers(2, 17)
                count = rng.integers(6, 31)
                switches = rng.integers(1, 5)
            elif name == "Modbus_Enumeration":
                rate = rng.uniform(0.4, 5.0)
                function_codes = rng.integers(3, 9)
                sequential = rng.uniform(0.65, 1.0)
                services = rng.integers(1, 3)
                count = rng.integers(8, 41)
            elif name == "Unauthorized_Control_Write":
                rate = rng.uniform(0.15, 4.0)
                read_write = rng.uniform(0.0, 0.65)
                deviation = rng.uniform(0.45, 1.0)
                alarm = rng.binomial(1, 0.68)
                function_codes = rng.integers(1, 5)
                count = rng.integers(2, 16)
            elif name == "HMI_Credential_Attack":
                rate = rng.uniform(0.2, 5.0)
                failed = rng.integers(0, 15)
                honey = rng.binomial(1, 0.65)
                if honey:
                    failed = min(failed, 1)
                services = 1
                count = rng.integers(3, 20)
            elif name == "FTP_Credential_Harvesting":
                rate = rng.uniform(0.1, 4.0)
                services = 1
                count = rng.integers(2, 12)
                ftp_failed = rng.integers(0, 4)
                ftp_honey = rng.binomial(1, 0.35)
                ftp_retrievals = rng.integers(1, 4)
                ftp_credentials = rng.binomial(1, 0.8)
            elif name == "ICS_Flood_DoS":
                rate = rng.uniform(18.0, 180.0)
                interval_std = rng.uniform(0.0, 0.08)
                services = rng.integers(1, 5)
                count = rng.integers(30, 201)
                switches = rng.integers(0, 3)

            values = [
                rate, interval_std, read_write, function_codes, sequential, deviation,
                failed, honey, switches, alarm, services, count,
                ftp_failed, ftp_honey, ftp_retrievals, ftp_credentials,
            ]
            rows.append(np.asarray(values, dtype=np.float64))
            labels.append(label)
    return np.vstack(rows), np.asarray(labels, dtype=np.int64)


def main() -> None:
    output = Path(os.environ.get("AMM_AI_MODEL_DIR", "/opt/models"))
    output.mkdir(parents=True, exist_ok=True)
    features, labels = generate_examples()
    train_x, test_x, train_y, test_y = train_test_split(
        features, labels, test_size=0.2, random_state=42, stratify=labels
    )
    classifier = RandomForestClassifier(
        n_estimators=300, max_depth=14, min_samples_leaf=2,
        class_weight="balanced_subsample", random_state=42, n_jobs=1,
    )
    classifier.fit(train_x, train_y)
    accuracy = float(accuracy_score(test_y, classifier.predict(test_x)))
    if accuracy < 0.90:
        raise RuntimeError(f"synthetic validation accuracy too low: {accuracy:.3f}")

    normal_x = features[labels == CLASSES.index("Normal_Plant_Baseline")]
    anomaly = IsolationForest(
        n_estimators=300, max_samples="auto", contamination=0.03,
        random_state=42, n_jobs=1,
    ).fit(normal_x)
    normal_scores = anomaly.score_samples(normal_x)
    joblib.dump(classifier, output / "attack_classifier.joblib", compress=3)
    joblib.dump(anomaly, output / "normal_isolation_forest.joblib", compress=3)
    (output / "model_metadata.json").write_text(
        json.dumps({
            "model_version": "amm-ai-synthetic-v1",
            "training_source": "deterministic synthetic feature windows",
            "seed": 20261213,
            "samples_per_class": 600,
            "classes": CLASSES,
            "features": FEATURES,
            "held_out_accuracy": round(accuracy, 5),
            "normal_score_p01": float(np.quantile(normal_scores, 0.01)),
            "normal_score_p99": float(np.quantile(normal_scores, 0.99)),
            "normal_score_median": float(np.median(normal_scores)),
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"trained {len(CLASSES)} classes; held-out accuracy={accuracy:.4f}; samples={len(features)}")


if __name__ == "__main__":
    main()
