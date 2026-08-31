"""
Tests for detector.py

Trains a tiny throwaway model on synthetic data (not the real CICIDS dataset)
so we can test detect_threat()'s logic — MITRE lookup, BENIGN handling,
output shape — independent of actual model accuracy.
"""
import pytest
import numpy as np
import detector


def _make_synthetic_logs(n_per_class=30):
    rng = np.random.RandomState(42)
    logs = []
    classes = ["BENIGN", "DDoS", "PortScan"]
    for cls in classes:
        for _ in range(n_per_class):
            logs.append({
                "flow_duration": float(rng.uniform(0, 10000)),
                "fwd_packets": int(rng.uniform(0, 100)),
                "bwd_packets": int(rng.uniform(0, 100)),
                "flow_bytes_per_sec": float(rng.uniform(0, 1000)),
                "flow_pkts_per_sec": float(rng.uniform(0, 100)),
                "syn_flag": int(rng.uniform(0, 5)),
                "fin_flag": int(rng.uniform(0, 5)),
                "psh_flag": int(rng.uniform(0, 5)),
                "fwd_iat_mean": float(rng.uniform(0, 500)),
                "pkt_length_mean": float(rng.uniform(0, 1500)),
                "attack_class": cls,
            })
    return logs


@pytest.fixture(scope="module", autouse=True)
def trained_model():
    """Train once for the whole test file — avoids retraining per test."""
    logs = _make_synthetic_logs()
    detector.train_model(logs)
    yield
    # Clean up any model files this test run created
    import os
    for path in [detector.MODEL_PATH, detector.SCALER_PATH, detector.ENCODER_PATH]:
        if os.path.exists(path):
            os.remove(path)


def test_extract_features_returns_correct_length():
    log = {"flow_duration": 100, "fwd_packets": 5}
    features = detector._extract_features(log)
    assert len(features) == len(detector.FEATURES)


def test_extract_features_missing_keys_default_to_zero():
    log = {}
    features = detector._extract_features(log)
    assert all(f == 0.0 for f in features)


def test_detect_threat_returns_list():
    log = {f: 1.0 for f in detector.FEATURES}
    result = detector.detect_threat(log)
    assert isinstance(result, list)


def test_detect_threat_result_shape_when_attack_detected():
    """When a non-BENIGN class is predicted, the result must contain all
    the fields app.py and database.py depend on."""
    log = {
        "flow_duration": 100, "fwd_packets": 90, "bwd_packets": 5,
        "flow_bytes_per_sec": 900, "flow_pkts_per_sec": 90,
        "syn_flag": 4, "fin_flag": 0, "psh_flag": 0,
        "fwd_iat_mean": 5, "pkt_length_mean": 100
    }
    result = detector.detect_threat(log)
    if result:
        hit = result[0]
        for key in ["technique_id", "technique_name", "attack_class",
                    "severity", "playbook", "response_action"]:
            assert key in hit


def test_mitre_map_covers_every_possible_class():
    """Every class the model could ever output must have a MITRE_MAP entry."""
    expected_classes = {"DDoS", "DoS", "PortScan", "BruteForce", "WebAttack",
                         "Infiltration", "Bot", "Other", "BENIGN"}
    assert expected_classes.issubset(set(detector.MITRE_MAP.keys()))


def test_benign_mitre_entry_has_no_technique():
    benign = detector.MITRE_MAP["BENIGN"]
    assert benign["technique_id"] is None
    assert benign["severity"] == "NONE"


def test_get_feature_importances_returns_all_features():
    importances = detector.get_feature_importances()
    assert set(importances.keys()) == set(detector.FEATURES)
    assert 0.9 <= sum(importances.values()) <= 1.1


def test_detect_threat_before_training_returns_empty():
    """If _model is None (app never trained), detect_threat must fail safe."""
    original_model = detector._model
    detector._model = None
    try:
        result = detector.detect_threat({f: 1.0 for f in detector.FEATURES})
        assert result == []
    finally:
        detector._model = original_model