import os
import secrets


from fastapi import FastAPI, Depends, HTTPException, Security
from fastapi.security import APIKeyHeader
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from app.db import engine, init_db, Event, Alert, save_events, load_all_events, save_alerts
from app.detector import SEVERITY_ORDER, run_detections
from app.parser import parse_line
from app.rules import load_rules

app = FastAPI(title="SentineLite", description ="A mini SIEM API", version ="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["GET"],
    allow_headers=["X-API-Key"],
)

init_db()

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

def require_api_key(key: str | None = Security(api_key_header)):
    """Reject any request that doesn't send the correct X-API-Key header."""
    expected = os.environ.get("SENTINEL_API_KEY")
    if not expected:
        raise HTTPException(status_code=500, detail="Server has no API key configured")
    if key is None or not secrets.compare_digest(key, expected):
        raise HTTPException(status_code=401, detail="Invaild or missing API key")
    

def get_session():
    """Open a database session for one request, and close it afterwards."""
    with Session(engine) as session:
        yield session
        

def alert_to_dict(a):
    """Turn an Alert row into a dictionary FastAPI can send as JSON."""
    return{
        "id": a.id,
        "rule": a.rule,
        "severity": a.severity,
        "mitre": a.mitre,
        "src_ip": a.src_ip,
        "user": a.user,
        "command": a.command,
        "count": a.count,
        "first_seen": a.first_seen,
        "last_seen": a.last_seen,
    }
    

@app.get("/health")
def health():
    """Simple check that the server is running."""
    return{"status": "ok"}

@app.get("/alerts", dependencies=[Depends(require_api_key)])
def list_alerts(severity: str | None = None, session: Session = Depends(get_session)):
    """List alerts, worst first. Optional filter: /alerts?severity=critical"""
    query = select(Alert)
    if severity:
        query = query.where(Alert.severity == severity.lower())
        
    alerts = session.scalars(query).all()
    alerts = sorted(alerts, key=lambda a: SEVERITY_ORDER.get(a.severity, 99))
    return [alert_to_dict(a) for a in alerts]

@app.get("/stats", dependencies=[Depends(require_api_key)])
def stats(session: Session = Depends(get_session)):
    """Summary numbers for a dashboard."""
    total_events = session.scalar(select(func.count()).select_from(Event))
    by_severity = dict(session.execute(
        select(Alert.severity, func.count()).group_by(Alert.severity)
    ).all())
    return{
        "total_events": total_events,
        "total_alerts": sum(by_severity.values()),
        "alerts_by_severity": by_severity,
    }

class IngestRequest(BaseModel):
    """The JSON body that clients send to POST /ingest."""
    lines: list[str] = Field(max_length=10_000)
    
@app.post("/ingest", dependencies =[Depends(require_api_key)])
def ingest(body: IngestRequest, session: Session = Depends(get_session)):
    """Receive raw log lines, store new events, and re-run detections."""
    parsed = [e for e in (parse_line(line) for line in body.lines) if e]
    added = save_events(session, parsed)
    
    alerts = run_detections(load_all_events(session), load_rules())
    save_alerts(session, alerts)
    
    return{
        "received_lines": len(body.lines),
        "parsed_events": len(parsed),
        "new_events": added,
        "duplicates_skipped": len(parsed) - added,
        "total_alerts": len(alerts),
    }  