from sklearn.model_selection import train_test_split
from cicids_loader import load_cicids
from detector import train_model, detect_threat, run_cross_validation
from sklearn.metrics import classification_report
import json, os

logs = load_cicids(data_folder="data", samples_per_class=1000)

labels = [l["attack_class"] for l in logs]
train_logs, test_logs = train_test_split(
    logs, test_size=0.3, stratify=labels, random_state=42
)

classes = train_model(train_logs)

ground_truth = []
predictions  = []
for log in test_logs:
    hits = detect_threat(log)
    pred_class = hits[0]["attack_class"] if hits else "BENIGN"
    predictions.append(pred_class)
    ground_truth.append(log["attack_class"])

report = classification_report(ground_truth, predictions, output_dict=True, zero_division=0)

os.makedirs("logs", exist_ok=True)
with open("logs/detection_metrics.json", "w") as f:
    json.dump(report, f, indent=2)

print("\n===== MULTI-CLASS DETECTION REPORT (held-out test set) =====")
print(classification_report(ground_truth, predictions, zero_division=0))

scores = run_cross_validation(logs)

print("\n===== YOUR RESUME NUMBERS =====")
print(f"Attack classes detected: {[c for c in classes if c != 'BENIGN']}")
print(f"Total classes:           {len(classes)}")
print(f"F1 Weighted (5-fold CV): {scores.mean():.2f}")
print(f"Total events:            {len(logs)}")
print(f"MITRE techniques mapped: {len(classes) - 1}")
print(f"ML Model:                Random Forest (multi-class)")