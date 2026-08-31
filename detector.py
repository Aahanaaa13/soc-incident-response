from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import cross_val_score, StratifiedKFold
import numpy as np
import json, os
import joblib
import logging
from responder import respond_to_threat

logger = logging.getLogger(__name__)

MODEL_PATH   = "model.pkl"
SCALER_PATH  = "scaler.pkl"
ENCODER_PATH = "encoder.pkl"

FEATURES = [
    "flow_duration", "fwd_packets", "bwd_packets",
    "flow_bytes_per_sec", "flow_pkts_per_sec",
    "syn_flag", "fin_flag", "psh_flag",
    "fwd_iat_mean", "pkt_length_mean"
]

# MITRE mapping per attack class
MITRE_MAP = {
    "DDoS": {
        "technique_id":   "T1498",
        "technique_name": "Network Denial of Service",
        "severity":       "CRITICAL",
        "playbook":       "Block source IP at perimeter firewall. Activate DDoS mitigation. Alert SOC L2 immediately."
    },
    "DoS": {
        "technique_id":   "T1499",
        "technique_name": "Endpoint Denial of Service",
        "severity":       "CRITICAL",
        "playbook":       "Rate-limit affected endpoints. Activate DoS mitigation rules. Capture traffic dump."
    },
    "PortScan": {
        "technique_id":   "T1046",
        "technique_name": "Network Service Scanning",
        "severity":       "MEDIUM",
        "playbook":       "Isolate source IP. Review firewall ACLs. Monitor for follow-on exploitation attempts."
    },
    "BruteForce": {
        "technique_id":   "T1110",
        "technique_name": "Brute Force Authentication",
        "severity":       "HIGH",
        "playbook":       "Lock targeted accounts. Alert SOC L2. Review full auth logs for that IP address."
    },
    "WebAttack": {
        "technique_id":   "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "severity":       "CRITICAL",
        "playbook":       "Block source IP at WAF. Review web server logs for successful exploitation. Patch vulnerable endpoints."
    },
    "Infiltration": {
        "technique_id":   "T1078",
        "technique_name": "Valid Accounts (Insider Threat)",
        "severity":       "CRITICAL",
        "playbook":       "Suspend compromised accounts. Isolate affected systems. Escalate to IR team immediately."
    },
    "Bot": {
        "technique_id":   "T1071",
        "technique_name": "Application Layer Protocol (C2)",
        "severity":       "HIGH",
        "playbook":       "Block C2 outbound connections. Isolate infected host. Capture memory dump for forensic analysis."
    },
    "Other": {
        "technique_id":   "T1040",
        "technique_name": "Network Sniffing / Unknown Threat",
        "severity":       "MEDIUM",
        "playbook":       "Flag for manual analyst review. Enable enhanced logging on source IP."
    },
    "BENIGN": {
        "technique_id":   None,
        "technique_name": None,
        "severity":       "NONE",
        "playbook":       "No action required."
    }
}

SEVERITY_SCORE = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}

_model   = None
_scaler  = None
_encoder = None

def _extract_features(log):
    return [float(log.get(f, 0)) for f in FEATURES]

def train_model(logs):
    global _model, _scaler, _encoder

    X = np.array([_extract_features(l) for l in logs])
    y_raw = np.array([l["attack_class"] for l in logs])

    _encoder = LabelEncoder()
    y = _encoder.fit_transform(y_raw)

    _scaler = StandardScaler()
    X_scaled = _scaler.fit_transform(X)

    _model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1
    )
    _model.fit(X_scaled, y)

    classes = list(_encoder.classes_)
    logger.info("Model trained | Classes: %s", classes)

    joblib.dump(_model, MODEL_PATH)
    joblib.dump(_scaler, SCALER_PATH)
    joblib.dump(_encoder, ENCODER_PATH)

    return classes

def get_feature_importances():
    if _model is None:
        return {}
    return dict(zip(FEATURES, [round(float(x), 4) for x in _model.feature_importances_]))

def load_or_train_model(logs):
    global _model, _scaler, _encoder
    if os.path.exists(MODEL_PATH) and os.path.exists(SCALER_PATH) and os.path.exists(ENCODER_PATH):
        _model   = joblib.load(MODEL_PATH)
        _scaler  = joblib.load(SCALER_PATH)
        _encoder = joblib.load(ENCODER_PATH)
        logger.info("Loaded saved model | Classes: %s", list(_encoder.classes_))
        return list(_encoder.classes_)
    else:
        return train_model(logs)

def detect_threat(log):
    if _model is None:
        return []

    x = np.array([_extract_features(log)]).reshape(1, -1)
    x_scaled = _scaler.transform(x)
    pred_encoded = _model.predict(x_scaled)[0]
    pred_class = _encoder.inverse_transform([pred_encoded])[0]

    if pred_class == "BENIGN":
        return []

    mitre = MITRE_MAP.get(pred_class, MITRE_MAP["Other"])
    action = respond_to_threat(mitre["severity"])
    return [{
        "technique_id":    mitre["technique_id"],
        "technique_name":  mitre["technique_name"],
        "attack_class":    pred_class,
        "severity":        mitre["severity"],
        "playbook":        mitre["playbook"],
        "response_action": action
    }]

def run_evaluation(logs):
    # 70/30 split
    split = int(len(logs) * 0.7)
    train_logs = logs[:split]
    test_logs  = logs[split:]

    classes = train_model(train_logs)

    ground_truth = []
    predictions  = []

    for log in test_logs:
        hits = detect_threat(log)
        pred_class = hits[0]["attack_class"] if hits else "BENIGN"
        predictions.append(pred_class)
        ground_truth.append(log["attack_class"])

    report = classification_report(
        ground_truth, predictions,
        output_dict=True,
        zero_division=0
    )

    os.makedirs("logs", exist_ok=True)
    with open("logs/detection_metrics.json", "w") as f:
        json.dump(report, f, indent=2)

    logger.info("MULTI-CLASS DETECTION REPORT")
    logger.info("\n%s", classification_report(ground_truth, predictions, zero_division=0))
    return report, classes

def run_cross_validation(logs):
    X = np.array([_extract_features(l) for l in logs])
    y_raw = np.array([l["attack_class"] for l in logs])

    encoder = LabelEncoder()
    y = encoder.fit_transform(y_raw)

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = RandomForestClassifier(
        n_estimators=100, random_state=42,
        class_weight="balanced", n_jobs=-1
    )

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    scores = cross_val_score(model, X_scaled, y, cv=cv, scoring='f1_weighted')

    logger.info("5-FOLD CROSS VALIDATION")
    logger.info("F1 Weighted (mean): %.2f", scores.mean())
    logger.info("F1 Weighted (std):  %.2f", scores.std())
    return scores