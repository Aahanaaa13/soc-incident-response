from cicids_loader import load_cicids
from detector import run_evaluation, run_cross_validation

# Load all attack types
logs = load_cicids(data_folder="data", samples_per_class=1000)

# Full evaluation
report, classes = run_evaluation(logs)

# Cross validation
scores = run_cross_validation(logs)

print("\n===== YOUR RESUME NUMBERS =====")
print(f"Attack classes detected: {[c for c in classes if c != 'BENIGN']}")
print(f"Total classes:           {len(classes)}")
print(f"F1 Weighted (5-fold CV): {scores.mean():.2f}")
print(f"Total events:            {len(logs)}")
print(f"MITRE techniques mapped: {len(classes) - 1}")
print(f"ML Model:                Random Forest (multi-class)")