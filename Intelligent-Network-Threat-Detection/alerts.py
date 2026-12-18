from database import add_alert, get_alerts

def record_detection(category, severity, confidence, source, details):
    add_alert(category, severity, confidence, source, details)
