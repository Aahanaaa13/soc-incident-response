import logging

logger = logging.getLogger(__name__)

def send_email_alert(severity):
    if severity == "HIGH":
        logger.warning("EMAIL ALERT SENT to security team (simulated)")
    else:
        logger.info("No email alert required")

def respond_to_threat(severity):
    if severity == "HIGH":
        send_email_alert(severity)
        return "IP blocked (simulated)"
    elif severity == "MEDIUM":
        return "Security alert generated"
    elif severity == "LOW":
        return "Event logged for review"
    else:
        return "No action taken"