"""
Tests for cicids_loader.py

Uses small, hand-built CSV fixtures instead of the real CICIDS2017 dataset
(which is too large to ship in the repo) — enough to verify the loading
and label-cleaning logic actually works correctly.
"""
import os
import shutil
import pytest
import pandas as pd

from cicids_loader import load_cicids, LABEL_MAP, FEATURES


TEST_DATA_DIR = "tests/fixture_data"


def _write_fixture_csv():
    """Create a tiny CSV with both Web Attack label encodings, an inf value,
    and an unmapped label, to exercise every branch of load_cicids()."""
    os.makedirs(TEST_DATA_DIR, exist_ok=True)

    rows = [
        # BENIGN rows
        {"Destination Port": 80, "Flow Duration": 1000, "Total Fwd Packets": 5,
         "Total Backward Packets": 4, "Flow Bytes/s": 500.0, "Flow Packets/s": 9.0,
         "SYN Flag Count": 1, "FIN Flag Count": 1, "Fwd PSH Flags": 0,
         "Fwd IAT Mean": 100.0, "Packet Length Mean": 300.0, "Label": "BENIGN"},
        # DDoS
        {"Destination Port": 443, "Flow Duration": 200, "Total Fwd Packets": 500,
         "Total Backward Packets": 0, "Flow Bytes/s": 99999.0, "Flow Packets/s": 999.0,
         "SYN Flag Count": 500, "FIN Flag Count": 0, "Fwd PSH Flags": 0,
         "Fwd IAT Mean": 1.0, "Packet Length Mean": 60.0, "Label": "DDoS"},
        # Web Attack — em-dash encoding
        {"Destination Port": 80, "Flow Duration": 500, "Total Fwd Packets": 10,
         "Total Backward Packets": 8, "Flow Bytes/s": 700.0, "Flow Packets/s": 20.0,
         "SYN Flag Count": 1, "FIN Flag Count": 1, "Fwd PSH Flags": 2,
         "Fwd IAT Mean": 50.0, "Packet Length Mean": 400.0, "Label": "Web Attack \u2013 XSS"},
        # Web Attack — mojibake \x96 encoding
        {"Destination Port": 80, "Flow Duration": 500, "Total Fwd Packets": 10,
         "Total Backward Packets": 8, "Flow Bytes/s": 700.0, "Flow Packets/s": 20.0,
         "SYN Flag Count": 1, "FIN Flag Count": 1, "Fwd PSH Flags": 2,
         "Fwd IAT Mean": 50.0, "Packet Length Mean": 400.0, "Label": "Web Attack \x96 Sql Injection"},
        # Unmapped label -> should fall into "Other"
        {"Destination Port": 21, "Flow Duration": 300, "Total Fwd Packets": 3,
         "Total Backward Packets": 3, "Flow Bytes/s": 100.0, "Flow Packets/s": 5.0,
         "SYN Flag Count": 1, "FIN Flag Count": 1, "Fwd PSH Flags": 0,
         "Fwd IAT Mean": 20.0, "Packet Length Mean": 200.0, "Label": "SomeUnknownAttackType"},
        # inf value in Flow Bytes/s -> must be cleaned to 0, not crash
        {"Destination Port": 22, "Flow Duration": 0, "Total Fwd Packets": 1,
         "Total Backward Packets": 0, "Flow Bytes/s": float("inf"), "Flow Packets/s": float("inf"),
         "SYN Flag Count": 1, "FIN Flag Count": 0, "Fwd PSH Flags": 0,
         "Fwd IAT Mean": 0.0, "Packet Length Mean": 0.0, "Label": "Brute Force"},
    ]

    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(TEST_DATA_DIR, "fixture.csv"), index=False)


@pytest.fixture(scope="module", autouse=True)
def setup_and_teardown_fixture_data():
    _write_fixture_csv()
    yield
    shutil.rmtree(TEST_DATA_DIR, ignore_errors=True)


def test_load_cicids_returns_logs_with_all_features():
    logs = load_cicids(data_folder=TEST_DATA_DIR, samples_per_class=100)
    assert len(logs) > 0
    for feature in FEATURES:
        assert feature in logs[0]


def test_both_web_attack_label_encodings_map_correctly():
    """Regression test for the real bug we discussed: CICIDS has two different
    byte encodings for 'Web Attack' labels. Both must map to WebAttack, not Other."""
    logs = load_cicids(data_folder=TEST_DATA_DIR, samples_per_class=100)
    web_attack_count = sum(1 for l in logs if l["attack_class"] == "WebAttack")
    assert web_attack_count == 2  # both fixture rows should have mapped correctly


def test_unmapped_label_falls_back_to_other():
    logs = load_cicids(data_folder=TEST_DATA_DIR, samples_per_class=100)
    classes_present = {log["attack_class"] for log in logs}
    assert "Other" in classes_present


def test_inf_values_are_cleaned_not_crashing():
    """A row with inf in Flow Bytes/s and Flow Packets/s must not crash loading,
    and must come back as a finite number (0), not inf."""
    logs = load_cicids(data_folder=TEST_DATA_DIR, samples_per_class=100)
    bruteforce_rows = [l for l in logs if l["attack_class"] == "BruteForce"]
    assert len(bruteforce_rows) == 1
    assert bruteforce_rows[0]["flow_bytes_per_sec"] != float("inf")
    assert bruteforce_rows[0]["flow_pkts_per_sec"] != float("inf")


def test_missing_data_folder_raises_file_not_found():
    with pytest.raises(FileNotFoundError):
        load_cicids(data_folder="tests/definitely_does_not_exist_xyz", samples_per_class=100)


def test_label_map_covers_expected_classes():
    """Sanity check that LABEL_MAP produces exactly the 8 classes the model expects."""
    mapped_classes = set(LABEL_MAP.values())
    expected = {"BENIGN", "DDoS", "PortScan", "DoS", "BruteForce", "WebAttack", "Infiltration", "Bot"}
    assert mapped_classes == expected