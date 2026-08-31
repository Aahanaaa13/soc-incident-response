"""
Tests for database.py

Uses a temporary, isolated SQLite file for each test (never touches your
real nexus_soc.db) so tests can run repeatedly without polluting real data.
"""
import os
import pytest
import database


@pytest.fixture
def temp_db(monkeypatch, tmp_path):
    """Point database.py at a throwaway SQLite file for the duration of one test."""
    test_db_path = str(tmp_path / "test_nexus.db")
    monkeypatch.setattr(database, "DB_PATH", test_db_path)
    database.init_db()
    yield test_db_path


def _fake_flow(**overrides):
    base = {
        "timestamp": "2026-08-29T12:00:00",
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.9",
        "dst_port": 443,
        "flow_duration": 1200.5,
        "fwd_packets": 10,
        "bwd_packets": 8,
        "flow_bytes_per_sec": 500.2,
        "flow_pkts_per_sec": 12.1,
        "syn_flag": 1,
        "fin_flag": 1,
        "psh_flag": 3,
        "fwd_iat_mean": 45.3,
        "pkt_length_mean": 512.0,
    }
    base.update(overrides)
    return base


def _fake_detection(attack_class="DDoS", severity="CRITICAL"):
    return [{
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "attack_class": attack_class,
        "severity": severity,
        "playbook": "Block source IP...",
        "response_action": "IP blocked (simulated)"
    }]


def test_init_db_creates_file(temp_db):
    assert os.path.exists(temp_db)


def test_save_event_and_retrieve(temp_db):
    database.save_event(_fake_flow(), _fake_detection(), mode="simulation")
    events = database.get_recent_events(limit=10)
    assert len(events) == 1
    assert events[0]["attack_class"] == "DDoS"
    assert events[0]["severity"] == "CRITICAL"
    assert events[0]["mode"] == "simulation"
    assert events[0]["src_ip"] == "10.0.0.5"


def test_save_benign_event_stores_correct_defaults(temp_db):
    """detect_threat() returns [] for BENIGN — save_event must handle that gracefully."""
    database.save_event(_fake_flow(), [], mode="live")
    events = database.get_recent_events(limit=10)
    assert events[0]["attack_class"] == "BENIGN"
    assert events[0]["severity"] == "NONE"
    assert events[0]["technique_id"] is None


def test_events_ordered_most_recent_first(temp_db):
    database.save_event(_fake_flow(), _fake_detection(attack_class="PortScan"), mode="live")
    database.save_event(_fake_flow(), _fake_detection(attack_class="DDoS"), mode="live")
    events = database.get_recent_events(limit=10)
    assert events[0]["attack_class"] == "DDoS"   # inserted last, should come first
    assert events[1]["attack_class"] == "PortScan"


def test_filter_by_severity(temp_db):
    database.save_event(_fake_flow(), _fake_detection(severity="CRITICAL"), mode="live")
    database.save_event(_fake_flow(), _fake_detection(severity="MEDIUM"), mode="live")
    critical_only = database.get_recent_events(severity="CRITICAL")
    assert len(critical_only) == 1
    assert critical_only[0]["severity"] == "CRITICAL"


def test_filter_by_mode(temp_db):
    database.save_event(_fake_flow(), _fake_detection(), mode="simulation")
    database.save_event(_fake_flow(), _fake_detection(), mode="live")
    live_only = database.get_recent_events(mode="live")
    assert len(live_only) == 1
    assert live_only[0]["mode"] == "live"


def test_limit_respected(temp_db):
    for _ in range(5):
        database.save_event(_fake_flow(), _fake_detection(), mode="live")
    events = database.get_recent_events(limit=2)
    assert len(events) == 2


def test_get_event_stats(temp_db):
    database.save_event(_fake_flow(), _fake_detection(attack_class="DDoS", severity="CRITICAL"), mode="live")
    database.save_event(_fake_flow(), [], mode="live")  # BENIGN
    stats = database.get_event_stats()
    assert stats["total_events"] == 2
    assert stats["by_severity"]["CRITICAL"] == 1
    assert stats["by_severity"]["NONE"] == 1
    assert stats["by_attack_class"]["DDoS"] == 1
    assert stats["by_attack_class"]["BENIGN"] == 1


def test_persistence_survives_reconnect(temp_db):
    """Simulates an app restart — opening a fresh connection to the same file
    must still see previously saved data."""
    database.save_event(_fake_flow(), _fake_detection(), mode="simulation")
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) as c FROM events")
    count = cur.fetchone()["c"]
    conn.close()
    assert count == 1