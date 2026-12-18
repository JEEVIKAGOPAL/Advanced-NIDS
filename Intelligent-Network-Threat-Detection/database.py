import sqlite3, json, os
from datetime import datetime, timezone
from passlib.hash import pbkdf2_sha256

DB_PATH = os.getenv("DATABASE_PATH", "data/nids.db")
def connect():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, prediction TEXT, anomaly TEXT, risk TEXT, score REAL, source TEXT, details TEXT);
        """)

def create_user(username, password, role="SOC Analyst", ignore_exists=False):
    with connect() as c:
        try:
            c.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                      (username, pbkdf2_sha256.hash(password), role))
        except sqlite3.IntegrityError:
            if not ignore_exists: raise ValueError("Username already exists")

def verify_user(username, password):
    with connect() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if row and pbkdf2_sha256.verify(password, row["password_hash"]):
        return dict(row)
    return None

def list_users():
    with connect() as c:
        return [dict(r) for r in c.execute("SELECT id,username,role FROM users ORDER BY id")]

def add_event(record, risk):
    pred = str(record.get("prediction", "Unknown"))
    anomaly = str(record.get("anomaly", "Unchecked"))
    score = float(record.get("risk_score", 0))
    source = str(record.get("source", "CSV upload"))
    with connect() as c:
        c.execute("INSERT INTO events(created_at,prediction,anomaly,risk,score,source,details) VALUES(?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), pred, anomaly, risk, score, source, json.dumps(record, default=str)))

def get_events(limit=100):
    with connect() as c:
        rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]

def get_recent_alerts(limit=100):
    return [e for e in get_events(limit) if e["risk"] in ("High","Critical") or e["prediction"].lower() not in ("normal","0","benign")]

def get_stats():
    with connect() as c:
        total = c.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
        alerts = c.execute("SELECT COUNT(*) n FROM events WHERE risk IN ('High','Critical')").fetchone()["n"]
        high = c.execute("SELECT COUNT(*) n FROM events WHERE risk='High'").fetchone()["n"]
        critical = c.execute("SELECT COUNT(*) n FROM events WHERE risk='Critical'").fetchone()["n"]
        normal = c.execute("SELECT COUNT(*) n FROM events WHERE lower(prediction) IN ('normal','0','benign')").fetchone()["n"]
    return {"total":total,"alerts":alerts,"high":high,"critical":critical,"normal":normal,"suspicious":max(0,total-normal)}

def clear_alerts():
    with connect() as c:
        c.execute("DELETE FROM events WHERE risk IN ('High','Critical')")

