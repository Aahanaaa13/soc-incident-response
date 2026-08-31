from flask import Flask, render_template, jsonify, request
from simulator import simulate_attack, load_once
from detector import detect_threat, run_evaluation, load_or_train_model, get_feature_importances
from cicids_loader import load_cicids
import packet_capture
import database
import json, os, threading
import logging
from dotenv import load_dotenv
from functools import wraps

load_dotenv()

API_KEY = os.getenv("API_KEY", "change-me-in-production")


def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        key = request.headers.get("X-API-Key")
        if key != API_KEY:
            return jsonify({"error": "unauthorized — missing or invalid X-API-Key header"}), 401
        return f(*args, **kwargs)
    return decorated

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
capture_state = {"running": False}

# Set up the database on startup
database.init_db()

# Train (or load) model on startup using CICIDS data
logger.info("Training model...")
logs = load_cicids(data_folder="data", samples_per_class=1000)
load_or_train_model(logs)
logger.info("Model ready.")

# Auto-start live packet capture on app launch
capture_state["running"] = True
t = threading.Thread(
    target=packet_capture.start_capture,
    kwargs={"interface": None},
    daemon=True
)
t.start()
logger.info("Live packet capture started automatically.")




@app.route("/")
def dashboard():
    """Simulation mode — uses dataset events"""
    event      = simulate_attack()
    detections = detect_threat(event)
    severity   = detections[0]["severity"]  if detections else "BENIGN"
    playbook   = detections[0]["playbook"]  if detections else "No action required."
    techniques = detections

    database.save_event(event, detections, mode="simulation")

    metrics = {}
    if os.path.exists("logs/detection_metrics.json"):
        with open("logs/detection_metrics.json") as f:
            metrics = json.load(f)

    return render_template(
        "dashboard.html",
        event=event, severity=severity,
        playbook=playbook, techniques=techniques,
        metrics=metrics, mode="simulation"
    )


@app.route("/live")
def live_dashboard():
    """Live mode — analyzes real network traffic"""
    flows = packet_capture.get_latest_flows(n=20)
    results = []

    for flow in flows:
        detections = detect_threat(flow)
        results.append({
            "flow":       flow,
            "detections": detections,
            "severity":   detections[0]["severity"] if detections else "BENIGN",
            "playbook":   detections[0]["playbook"] if detections else "No action required."
        })

    return render_template("live_dashboard.html", results=results, mode="live")


@app.route("/api/live-feed")
def live_feed():
    """JSON API — for real-time dashboard updates"""
    flows = packet_capture.get_latest_flows(n=5)
    results = []
    for flow in flows:
        detections = detect_threat(flow)
        database.save_event(flow, detections, mode="live")
        results.append({
            "timestamp":  flow.get("timestamp"),
            "src_ip":     flow.get("src_ip"),
            "dst_ip":     flow.get("dst_ip"),
            "dst_port":   flow.get("dst_port"),
            "severity":   detections[0]["severity"] if detections else "BENIGN",
            "attack":     detections[0]["attack_class"] if detections else "BENIGN",
            "technique":  detections[0]["technique_id"] if detections else None,
            "playbook":   detections[0]["playbook"] if detections else "No action required."
        })
    return jsonify(results)


@app.route("/api/feature-importances")
def feature_importances():
    return jsonify(get_feature_importances())


@app.route("/api/history")
@require_api_key
def history():
    """Query persisted event history from SQLite — survives restarts."""
    limit    = request.args.get("limit", 50, type=int)
    severity = request.args.get("severity", None)
    mode     = request.args.get("mode", None)
    events = database.get_recent_events(limit=limit, severity=severity, mode=mode)
    return jsonify(events)


@app.route("/api/history/stats")
@require_api_key
def history_stats():
    """Summary stats over all persisted events — total, by severity, by attack class."""
    return jsonify(database.get_event_stats())


@app.route("/start-capture")
@require_api_key
def start_capture():
    """Start live packet capture in background thread"""
    if capture_state["running"]:
        return jsonify({"status": "capture already running"})

    capture_state["running"] = True
    t = threading.Thread(
        target=packet_capture.start_capture,
        kwargs={"interface": None},
        daemon=True
    )
    t.start()
    return jsonify({"status": "capture started"})


if __name__ == "__main__":
    debug_mode = os.getenv("FLASK_DEBUG", "False").lower() == "true"
    app.run(debug=debug_mode)