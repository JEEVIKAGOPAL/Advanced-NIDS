def risk_for(record):
    score=float(record.get("risk_score",0))
    pred=str(record.get("prediction","")).lower()
    anomaly=str(record.get("anomaly","")).lower()
    if score>=0.85 or (pred not in ("normal","benign","0","untrained") and pred):
        return "Critical" if score>=0.95 else "High"
    if anomaly=="anomaly" or score>=0.6:return "Medium"
    return "Low"
