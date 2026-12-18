import csv, io
def _csv(rows):
    buf=io.StringIO()
    if not rows:return b""
    writer=csv.DictWriter(buf,fieldnames=list(rows[0].keys()),extrasaction="ignore")
    writer.writeheader(); writer.writerows(rows)
    return buf.getvalue().encode("utf-8")
def alerts_csv(rows): return _csv(rows)
def metrics_csv(metrics):
    return _csv([{"metric":k,"value":v} for k,v in metrics.items()])
