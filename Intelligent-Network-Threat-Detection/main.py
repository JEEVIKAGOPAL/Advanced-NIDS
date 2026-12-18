import os, io, json, secrets
from datetime import datetime, timezone
from typing import Optional
import pandas as pd
from fastapi import FastAPI, Request, UploadFile, File, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from database import init_db, add_event, get_stats, get_recent_alerts, get_events, clear_alerts, create_user, verify_user, list_users
from detection import train_models, predict_frame, load_metrics
from preprocessing import clean_traffic
from risk_assessment import risk_for
from reports import alerts_csv, metrics_csv

APP_SECRET = os.getenv("APP_SECRET_KEY", "local-development-secret-change-me")
app = FastAPI(title="Intelligent Network Threat Detection")
app.add_middleware(SessionMiddleware, secret_key=APP_SECRET, same_site="lax", https_only=os.getenv("COOKIE_SECURE","false").lower()=="true")
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

@app.on_event("startup")
def startup():
    init_db()
    username = os.getenv("ADMIN_USERNAME", "admin")
    password = os.getenv("ADMIN_PASSWORD", "ChangeMe-123!")
    if not verify_user(username, password):
        create_user(username, password, "Administrator", ignore_exists=True)

def current_user(request: Request):
    return request.session.get("user")

def require_user(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Please sign in")
    return user

def page(request, name, **context):
    return templates.TemplateResponse(name, {"request": request, "user": current_user(request), **context})

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return page(request, "login.html", error=None)

@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    user = verify_user(username, password)
    if not user:
        return page(request, "login.html", error="Invalid username or password")
    request.session["user"] = {"username": user["username"], "role": user["role"]}
    return RedirectResponse("/", status_code=303)

@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    user = require_user(request)
    return page(request, "dashboard.html", stats=get_stats(), alerts=get_recent_alerts(8), metrics=load_metrics())

@app.get("/traffic", response_class=HTMLResponse)
def traffic_page(request: Request):
    require_user(request)
    return page(request, "traffic.html", events=get_events(100), message=None)

@app.post("/traffic/upload", response_class=HTMLResponse)
async def upload_traffic(request: Request, file: UploadFile = File(...)):
    require_user(request)
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(400, "Upload a CSV file")
    raw = await file.read()
    if len(raw) > 15 * 1024 * 1024:
        raise HTTPException(413, "CSV must be smaller than 15 MB")
    try:
        df = pd.read_csv(io.BytesIO(raw))
        clean = clean_traffic(df)
        predictions = predict_frame(clean)
        for record in predictions.to_dict(orient="records"):
            risk = risk_for(record)
            add_event(record, risk)
        msg = f"Processed {len(predictions)} traffic records."
    except Exception as exc:
        msg = f"Could not process CSV: {str(exc)}"
    return page(request, "traffic.html", events=get_events(100), message=msg)

@app.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request):
    require_user(request)
    return page(request, "alerts.html", alerts=get_recent_alerts(250))

@app.post("/alerts/clear")
def clear_alerts_route(request: Request):
    user = require_user(request)
    if user["role"] != "Administrator":
        raise HTTPException(403, "Administrator role required")
    clear_alerts()
    return RedirectResponse("/alerts", status_code=303)

@app.get("/model", response_class=HTMLResponse)
def model_page(request: Request):
    require_user(request)
    return page(request, "model.html", metrics=load_metrics(), message=None)

@app.post("/model/train", response_class=HTMLResponse)
async def model_train(request: Request, file: UploadFile = File(...)):
    require_user(request)
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(400, "Upload a labelled CSV dataset")
    raw = await file.read()
    try:
        df = pd.read_csv(io.BytesIO(raw))
        result = train_models(clean_traffic(df))
        return page(request, "model.html", metrics=result, message="Model training completed.")
    except Exception as exc:
        return page(request, "model.html", metrics=load_metrics(), message=f"Training failed: {exc}")

@app.get("/monitoring", response_class=HTMLResponse)
def monitoring_page(request: Request):
    require_user(request)
    return page(request, "monitoring.html", stats=get_stats())

@app.post("/monitoring/demo")
def demo_monitor(request: Request):
    require_user(request)
    # Clearly labelled synthetic demonstration records; this is not packet capture.
    samples = [
        {"duration": 0.4, "src_bytes": 120, "dst_bytes": 900, "packet_count": 8, "protocol": "TCP", "label": "Normal"},
        {"duration": 0.02, "src_bytes": 9000, "dst_bytes": 20, "packet_count": 180, "protocol": "TCP", "label": "Attack"},
        {"duration": 1.8, "src_bytes": 500, "dst_bytes": 700, "packet_count": 12, "protocol": "UDP", "label": "Normal"},
    ]
    for sample in samples:
        result = predict_frame(pd.DataFrame([sample])).iloc[0].to_dict()
        result["source"] = "SIMULATED DEMO"
        add_event(result, risk_for(result))
    return RedirectResponse("/monitoring", status_code=303)

@app.get("/api/health")
def health():
    return {"status":"ok", "service":"Intelligent Network Threat Detection", "mode":"CSV + simulated demo; no packet capture"}

@app.get("/api/stats")
def api_stats(request: Request):
    require_user(request)
    return get_stats()

@app.get("/reports/alerts.csv")
def download_alerts(request: Request):
    require_user(request)
    return StreamingResponse(io.BytesIO(alerts_csv(get_events(10000))), media_type="text/csv",
        headers={"Content-Disposition":"attachment; filename=network_alerts.csv"})

@app.get("/reports/model.csv")
def download_metrics(request: Request):
    require_user(request)
    return StreamingResponse(io.BytesIO(metrics_csv(load_metrics())), media_type="text/csv",
        headers={"Content-Disposition":"attachment; filename=model_metrics.csv"})

@app.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request):
    user = require_user(request)
    if user["role"] != "Administrator":
        raise HTTPException(403, "Administrator role required")
    return page(request, "users.html", users=list_users(), message=None)

@app.post("/admin/users")
def add_user(request: Request, username: str = Form(...), password: str = Form(...), role: str = Form(...)):
    user = require_user(request)
    if user["role"] != "Administrator":
        raise HTTPException(403, "Administrator role required")
    if role not in ("SOC Analyst", "Administrator") or len(password) < 10:
        raise HTTPException(400, "Choose a valid role and password of at least 10 characters")
    create_user(username.strip(), password, role)
    return RedirectResponse("/admin/users", status_code=303)
