from contextlib import asynccontextmanager

import re

import asyncio

from datetime import datetime, timezone, timedelta

from pathlib import Path

import os

from dotenv import load_dotenv

load_dotenv(override=False)

CYBEREEN_API_KEY = os.getenv("CYBEREEN_API_KEY", "").strip()

DASHBOARD_USERNAME = os.getenv("DASHBOARD_USERNAME", "").strip()

DASHBOARD_PASSWORD_HASH = os.getenv("DASHBOARD_PASSWORD_HASH", "").strip()

SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()

SESSION_COOKIE_NAME = "cybereen_session"

SESSION_MAX_AGE = 60 * 60 * 8

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Header, Request, Response

from pydantic import BaseModel

import secrets

import hashlib

import hmac

from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

session_serializer = URLSafeTimedSerializer(SESSION_SECRET)

from fastapi.middleware.cors import CORSMiddleware

from fastapi.responses import FileResponse, RedirectResponse, HTMLResponse

from fastapi.staticfiles import StaticFiles

from sqlalchemy import select, func

from backend.database import Base, engine, get_session

from backend.models import SecurityEvent, Incident, DashboardSession

from backend.schemas import EventIn

from backend.detection.engine import (

    analyze_event,

    cleanup_detection_state,

)

from backend.services.alerts import ConnectionManager

class LoginRequest(BaseModel):

    username: str

    password: str

manager = ConnectionManager()

Base.metadata.create_all(bind=engine)

# ==========================================================

# DASHBOARD AUTHENTICATION

# ==========================================================

def verify_dashboard_password(password: str) -> bool:

    if not DASHBOARD_PASSWORD_HASH:

        return False

    try:

        algorithm, iterations, salt, expected_hash = (

            DASHBOARD_PASSWORD_HASH.split("$")

        )

        if algorithm != "pbkdf2_sha256" or int(iterations) != 600000:

            return False

        calculated_hash = hashlib.pbkdf2_hmac(

            "sha256",

            password.encode("utf-8"),

            bytes.fromhex(salt),

            int(iterations)

        ).hex()

        return hmac.compare_digest(calculated_hash, expected_hash)

    except (ValueError, TypeError):

        return False

def create_dashboard_session(db):

    raw_token = secrets.token_urlsafe(32)

    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()

    session = DashboardSession(

        token_hash=token_hash,

        username=DASHBOARD_USERNAME,

        expires_at=datetime.now(timezone.utc) + timedelta(seconds=SESSION_MAX_AGE)

    )

    db.add(session)

    db.commit()

    return raw_token

def verify_dashboard_session(token: str):

    token_hash = hashlib.sha256(token.encode()).hexdigest()

    now = datetime.now(timezone.utc)

    with get_session() as db:

        session = db.scalar(

            select(DashboardSession).where(

                DashboardSession.token_hash == token_hash

            )

        )

        if not session:

            return False

        expires_at = session.expires_at

        if expires_at.tzinfo is None:

            expires_at = expires_at.replace(tzinfo=timezone.utc)

        if expires_at <= now or session.username != DASHBOARD_USERNAME:

            db.delete(session)

            db.commit()

            return False

        return True

def require_dashboard_session(request: Request):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token or not verify_dashboard_session(token):
        raise HTTPException(status_code=401, detail="Authentication required")
    return DASHBOARD_USERNAME

# ==========================================================

# MITRE ATT&CK MAPPINGS

# ==========================================================

MITRE_ATTACK_MAPPING = {

    "BRUTE_FORCE": {

        "technique_id": "T1110",

        "technique_name": "Brute Force",

        "tactic": "Credential Access",

        "reference": "https://attack.mitre.org/techniques/T1110/"

    },

    "PASSWORD_SPRAY": {

        "technique_id": "T1110.003",

        "technique_name": "Password Spraying",

        "tactic": "Credential Access",

        "reference": "https://attack.mitre.org/techniques/T1110/003/"

    },

    "PORT_SCAN": {

        "technique_id": "T1046",

        "technique_name": "Network Service Discovery",

        "tactic": "Discovery",

        "reference": "https://attack.mitre.org/techniques/T1046/"

    },

    "SUSPICIOUS_LOGIN_AFTER_FAILURES": {

        "technique_id": "T1078",

        "technique_name": "Valid Accounts",

        "tactic": "Initial Access / Persistence / Privilege Escalation",

        "reference": "https://attack.mitre.org/techniques/T1078/"

    },

    "MALWARE": {

        "technique_id": "T1204",

        "technique_name": "User Execution",

        "tactic": "Execution",

        "reference": "https://attack.mitre.org/techniques/T1204/"

    },

    "SUSPICIOUS_POWERSHELL": {

        "technique_id": "T1059.001",

        "technique_name": "PowerShell",

        "tactic": "Execution",

        "reference": "https://attack.mitre.org/techniques/T1059/001/"

    },

    "SUSPICIOUS_PROCESS": {

        "technique_id": "T1059",

        "technique_name": "Command and Scripting Interpreter",

        "tactic": "Execution",

        "reference": "https://attack.mitre.org/techniques/T1059/"

    },

    "PRIVILEGE_ASSIGNMENT": {

        "technique_id": "T1078",

        "technique_name": "Valid Accounts",

        "tactic": "Privilege Escalation",

        "reference": "https://attack.mitre.org/techniques/T1078/"

    },

    "PRIVILEGED_GROUP_CHANGE": {

        "technique_id": "T1098",

        "technique_name": "Account Manipulation",

        "tactic": "Persistence / Privilege Escalation",

        "reference": "https://attack.mitre.org/techniques/T1098/"

    },

    "SERVICE_INSTALL": {

        "technique_id": "T1543.003",

        "technique_name": "Windows Service",

        "tactic": "Persistence / Privilege Escalation",

        "reference": "https://attack.mitre.org/techniques/T1543/003/"

    },

     "SCHEDULED_TASK_CREATION": {

        "technique_id": "T1053.005",

        "technique_name": "Scheduled Task",

        "tactic": "Execution / Persistence",

        "reference": "https://attack.mitre.org/techniques/T1053/005/"

    },

    "ACCOUNT_ENUMERATION_BURST": {

        "technique_id": "T1069.001",

        "technique_name": "Permission Groups Discovery: Local Groups",

        "tactic": "Discovery",

        "reference": "https://attack.mitre.org/techniques/T1069/001/"

    }

}

ACCOUNT_CHANGE_MAPPING = {

    "account_created": {

        "technique_id": "T1136",

        "technique_name": "Create Account",

        "tactic": "Persistence",

        "reference": "https://attack.mitre.org/techniques/T1136/"

    },

    "group_membership_change": {

        "technique_id": "T1098",

        "technique_name": "Account Manipulation",

        "tactic": "Persistence / Privilege Escalation",

        "reference": "https://attack.mitre.org/techniques/T1098/"

    },

    "account_deleted": {

        "technique_id": "T1531",

        "technique_name": "Account Access Removal",

        "tactic": "Impact",

        "reference": "https://attack.mitre.org/techniques/T1531/"

    }

}

def get_mitre_mapping(rule_id, event_type):

    if not rule_id:

        return None

    if rule_id == "ACCOUNT_CHANGE":

        return ACCOUNT_CHANGE_MAPPING.get(

            str(event_type).lower().strip()

        )

    return MITRE_ATTACK_MAPPING.get(rule_id)

# ==========================================================

# APPLICATION

# ==========================================================

async def detection_cleanup_loop():

    """Periodically remove expired detection tracking data."""

    while True:

        cleanup_detection_state()

        await asyncio.sleep(60)

@asynccontextmanager

async def lifespan(app: FastAPI):

    cleanup_task = asyncio.create_task(detection_cleanup_loop())

    try:

        yield

    finally:

        cleanup_task.cancel()

        try:

            await cleanup_task

        except asyncio.CancelledError:

            pass

app = FastAPI(

    title="CyberEen Security Monitoring API",

    description=(

        "Security event ingestion, advanced Windows detection, "

        "MITRE ATT&CK mapping, incident management and live alerts."

    ),

    version="0.4.0",

    lifespan=lifespan

)


@app.post("/api/auth/login")

def dashboard_login(data: LoginRequest, response: Response):

    if not DASHBOARD_USERNAME or not DASHBOARD_PASSWORD_HASH:

        raise HTTPException(

            status_code=500,

            detail="Dashboard credentials are not configured"

        )

    if (

        not hmac.compare_digest(data.username, DASHBOARD_USERNAME)

        or not verify_dashboard_password(data.password)

    ):

        raise HTTPException(

            status_code=401,

            detail="Invalid username or password"

        )

    with get_session() as db:

        token = create_dashboard_session(db)

    response.set_cookie(

        key=SESSION_COOKIE_NAME,

        value=token,

        httponly=True,

        secure=False,

        samesite="lax",

        max_age=SESSION_MAX_AGE,

        path="/"

    )

    return {"authenticated": True}


@app.post("/api/auth/logout")

def dashboard_logout(request: Request, response: Response):

    token = request.cookies.get(SESSION_COOKIE_NAME)

    if token:

        token_hash = hashlib.sha256(token.encode()).hexdigest()

        with get_session() as db:

            session = db.scalar(

                select(DashboardSession).where(

                    DashboardSession.token_hash == token_hash

                )

            )

            if session:

                db.delete(session)

                db.commit()

    response.delete_cookie(

        key=SESSION_COOKIE_NAME,

        path="/",

        httponly=True,

        samesite="lax",

        secure=False

    )

    return {"authenticated": False}

app.add_middleware(

    CORSMiddleware,

    allow_origins=os.getenv("CORS_ORIGINS", "*").split(","),

    allow_credentials=False,

    allow_methods=["*"],

    allow_headers=["*"]

)

# ==========================================================

# HEALTH

# ==========================================================

@app.get("/api/health")

def health():

    return {

        "status": "ok",

        "service": "CyberEen",

        "version": "0.4.0",

        "timestamp": datetime.now(timezone.utc).isoformat()

    }

# ==========================================================

# INGEST SECURITY EVENTS

# ==========================================================

@app.post("/api/events", status_code=201)

async def ingest_event(

    payload: EventIn,

    authorization: str | None = Header(default=None)

):

    if not CYBEREEN_API_KEY:

        raise HTTPException(

            status_code=503,

            detail="Event ingestion authentication is not configured."

        )

    expected = f"Bearer {CYBEREEN_API_KEY}"

    if not authorization or not secrets.compare_digest(

        authorization, expected

    ):

        raise HTTPException(

            status_code=401,

            detail="Invalid or missing API authentication token."

        )

    with get_session() as db:

        result = analyze_event(payload)

        mitre_mapping = get_mitre_mapping(

            result["rule_id"],

            payload.event_type

        )

        event = SecurityEvent(

            event_type=payload.event_type,

            source_ip=payload.source_ip,

            username=payload.username,

            message=payload.message,

            outcome=payload.outcome,

            destination_ip=payload.destination_ip,

            destination_port=payload.destination_port,

            protocol=payload.protocol,

            severity=result["severity"],

            detected=result["detected"],

            detection_reason=result["reason"],

            occurred_at=payload.occurred_at or datetime.now(timezone.utc)

        )

        db.add(event)

        db.flush()

        incident_data = None

        duplicate_incident = False

        if result["detected"]:

            if result["rule_id"] == "ACCOUNT_ENUMERATION_BURST":

                process_match = re.search(

                    r"Process:\s*(.*?)\.\s*PID:\s*([^\s.]+)",

                    result["reason"],

                    re.IGNORECASE

                )

                correlation_marker = None

                if process_match:

                    process_name = process_match.group(1).strip()

                    process_pid = process_match.group(2).strip()

                    correlation_marker = (

                        f"Process: {process_name}. PID: {process_pid}."

                    )

                candidates = db.scalars(

                    select(Incident)

                    .where(

                        Incident.title == result["title"],

                        Incident.source_ip == payload.source_ip,

                        Incident.status.in_(["open", "investigating"])

                    )

                    .order_by(Incident.id.desc())

                ).all()

                existing = next(

                    (

                        candidate for candidate in candidates

                        if correlation_marker

                        and correlation_marker.casefold()

                        in (candidate.description or "").casefold()

                    ),

                    None

                )

            else:

                existing = db.scalar(

                    select(Incident)

                    .where(

                        Incident.title == result["title"],

                        Incident.source_ip == payload.source_ip,

                        Incident.status.in_(["open", "investigating"])

                    )

                    .order_by(Incident.id.desc())

                    .limit(1)

                )

            if existing:

                duplicate_incident = True

                incident_data = {

                    "id": existing.id,

                    "title": existing.title,

                    "severity": existing.severity,

                    "status": existing.status

                }

            else:

                incident = Incident(

                    title=result["title"],

                    severity=result["severity"],

                    source_ip=payload.source_ip,

                    description=result["reason"],

                    status="open"

                )

                db.add(incident)

                db.flush()

                incident_data = {

                    "id": incident.id,

                    "title": incident.title,

                    "severity": incident.severity,

                    "status": incident.status

                }

        db.commit()

        response = {

            "event_id": event.id,

            "detected": result["detected"],

            "severity": result["severity"],

            "rule_id": result["rule_id"],

            "reason": result["reason"],

            "mitre_attack": mitre_mapping,

            "incident": incident_data,

            "duplicate_incident": duplicate_incident

        }

    await manager.broadcast({

        "type": "security_event",

        "data": response

    })

    return response

# ==========================================================

# EVENTS

# ==========================================================

@app.get("/api/events")

def list_events(request: Request, limit: int = 50):

    require_dashboard_session(request)

    limit = max(1, min(limit, 200))

    with get_session() as db:

        rows = db.scalars(

            select(SecurityEvent)

            .order_by(SecurityEvent.id.desc())

            .limit(limit)

        ).all()

        return [row.to_dict() for row in rows]

# ==========================================================

# INCIDENTS

# ==========================================================

@app.get("/api/incidents")
def list_incidents(request: Request):
    require_dashboard_session(request)
    with get_session() as db:
        rows = db.scalars(
            select(Incident).order_by(Incident.id.desc()).limit(200)
        ).all()
        return [row.to_dict() for row in rows]


@app.patch("/api/incidents/{incident_id}")

def update_incident(request: Request, incident_id: int, status: str):

    require_dashboard_session(request)

    if status not in {"open", "investigating", "resolved"}:

        raise HTTPException(

            status_code=400,

            detail="Invalid incident status"

        )

    with get_session() as db:

        incident = db.get(Incident, incident_id)

        if not incident:

            raise HTTPException(

                status_code=404,

                detail="Incident not found"

            )

        incident.status = status

        db.commit()

        return incident.to_dict()

# ==========================================================

# DASHBOARD

# ==========================================================

@app.get("/api/dashboard")

def dashboard(request: Request):

    require_dashboard_session(request)

    with get_session() as db:

        total = db.scalar(

            select(func.count(SecurityEvent.id))

        ) or 0

        detected = db.scalar(

            select(func.count(SecurityEvent.id))

            .where(SecurityEvent.detected.is_(True))

        ) or 0

        critical = db.scalar(

            select(func.count(SecurityEvent.id))

            .where(SecurityEvent.severity == "critical")

        ) or 0

        open_incidents = db.scalar(

            select(func.count(Incident.id))

            .where(Incident.status != "resolved")

        ) or 0

        return {

            "total_events": total,

            "detected_threats": detected,

            "critical_events": critical,

            "open_incidents": open_incidents

        }

# ==========================================================

# SEVERITY ANALYTICS

# ==========================================================

@app.get("/api/dashboard/severity")

def severity_analytics(request: Request):
    require_dashboard_session(request)
    with get_session() as db:

        rows = db.execute(

            select(

                SecurityEvent.severity,

                func.count(SecurityEvent.id)

            ).group_by(SecurityEvent.severity)

        ).all()

        counts = {

            "critical": 0,

            "high": 0,

            "medium": 0,

            "low": 0

        }

        for severity, count in rows:

            level = str(severity or "low").lower()

            if level in counts:

                counts[level] = count

        counts["total"] = sum(counts.values())

        return counts

# ==========================================================

# MITRE ATT&CK

# ==========================================================

@app.get("/api/mitre")

def list_mitre_mappings(request: Request):
    require_dashboard_session(request)
    mappings = []

    for rule_id, mapping in MITRE_ATTACK_MAPPING.items():

        mappings.append({

            "rule_id": rule_id,

            **mapping

        })

    for event_type, mapping in ACCOUNT_CHANGE_MAPPING.items():

        mappings.append({

            "rule_id": "ACCOUNT_CHANGE",

            "event_type": event_type,

            **mapping

        })

    return {

        "total_mappings": len(mappings),

        "mappings": mappings

    }

# ==========================================================

# WEBSOCKET

# ==========================================================

@app.websocket("/ws/alerts")

async def websocket_alerts(websocket: WebSocket):
    token = websocket.cookies.get(SESSION_COOKIE_NAME)
    if not token or not verify_dashboard_session(token):
        await websocket.close(code=1008)
        return
    await manager.connect(websocket)

    try:

        while True:

            await websocket.receive_text()

    except WebSocketDisconnect:

        manager.disconnect(websocket)

# ==========================================================

# FRONTEND

# ==========================================================

frontend_dir = Path(__file__).resolve().parent.parent / "frontend"

@app.get("/login")
def login_page():
    return FileResponse(frontend_dir / "login.html")


@app.get("/")
def dashboard_home(request: Request):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token or not verify_dashboard_session(token):
        return RedirectResponse(url="/login", status_code=303)
    return FileResponse(frontend_dir / "index.html")


@app.get("/style.css")
def dashboard_css(request: Request):
    require_dashboard_session(request)
    return FileResponse(frontend_dir / "style.css")


@app.get("/app.js")
def dashboard_js(request: Request):
    require_dashboard_session(request)
    return FileResponse(frontend_dir / "app.js")
