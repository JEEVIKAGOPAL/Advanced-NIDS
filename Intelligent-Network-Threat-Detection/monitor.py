"""
Safe monitoring adapter placeholder.
For the Render deployment, use uploaded network-flow CSVs or connect to an
authorised flow-export source. Render generally cannot capture packets from
your personal/local network interface. Do not enable packet capture on networks
without the owner's permission.
"""
def monitoring_status():
    return {
        "mode": "CSV / authorised flow input",
        "status": "Ready",
        "message": "Upload an authorised network-flow CSV to analyse traffic."
    }
