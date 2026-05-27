from flask import Flask, render_template, jsonify
from simulator import simulate_attack, load_once
from detector import detect_threat, run_evaluation, train_model
from cicids_loader import load_cicids
import packet_capture
import json, os, threading

app = Flask(__name__)

# Train model on startup using CICIDS data
print("Training model...")
logs = load_cicids(data_folder="data", samples_per_class=1000)
train_model(logs)
print("Model ready.")

@app.route("/")
def dashboard():
    """Simulation mode — uses dataset events"""
    event      = simulate_attack()
    detections = detect_threat(event)
    severity   = detections[0]["severity"]  if detections else "BENIGN"
    playbook   = detections[0]["playbook"]  if detections else "No action required."
    techniques = detections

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

@app.route("/start-capture")
def start_capture():
    """Start live packet capture in background thread"""
    t = threading.Thread(
        target=packet_capture.start_capture,
        kwargs={"interface": None},
        daemon=True
    )
    t.start()
    return jsonify({"status": "capture started"})

if __name__ == "__main__":
    app.run(debug=True)