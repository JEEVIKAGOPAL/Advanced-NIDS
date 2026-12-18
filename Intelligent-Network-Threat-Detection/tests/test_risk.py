from risk_assessment import risk_for
def test_risk_levels():
    assert risk_for({"prediction":"Normal","anomaly":"Normal","risk_score":0.1})=="Low"
    assert risk_for({"prediction":"Attack","anomaly":"Normal","risk_score":0.9})=="High"
