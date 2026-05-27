def send_email_alert(severity):
    if severity == "HIGH":
        print("EMAIL ALERT SENT to security team (simulated)")
    else:
        print("No email alert required")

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
