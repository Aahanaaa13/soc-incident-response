from cicids_loader import load_cicids
import random, json, os
import logging

logger = logging.getLogger(__name__)

_logs = None

def load_once():
    global _logs
    if _logs is None:
        _logs = load_cicids(data_folder="data", samples_per_class=500)
        logger.info("Loaded %d events for simulation", len(_logs))
    return _logs

def simulate_attack():
    logs = load_once()
    event = random.choice(logs)
    os.makedirs("logs", exist_ok=True)
    with open("logs/events.json", "a") as f:
        f.write(json.dumps(event) + "\n")
    return event