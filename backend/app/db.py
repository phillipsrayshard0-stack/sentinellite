import hashlib
import os

from datetime import datetime

from sqlalchemy import create_engine, select, func, delete, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session

from app.detector import load_events, to_datetime

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///sentinellite.db")
engine = create_engine(DATABASE_URL)

class Base(DeclarativeBase):
    pass

class Event(Base):
    """One row in the 'events' table = one parsed log line."""
    __tablename__ = "events"
    
    id: Mapped[int] = mapped_column(primary_key=True)
    time: Mapped[datetime]
    host: Mapped[str] = mapped_column(String(100))
    event_type: Mapped[str] = mapped_column(String(50), index=True)
    user: Mapped[str | None] = mapped_column(String(100))
    src_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    port: Mapped[int | None]
    detail: Mapped[str | None] = mapped_column(String(500))
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    
class Alert(Base):
    """One row in the 'alerts' table = one detection that fired."""
    __tablename__ = "alerts"
    
    id: Mapped[int] = mapped_column(primary_key=True)
    rule: Mapped[str] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    mitre: Mapped[str] = mapped_column(String(20))
    src_ip: Mapped[str | None] = mapped_column(String(45))
    user: Mapped[str | None] = mapped_column(String(100))
    command: Mapped[str | None] = mapped_column(String(500))
    count: Mapped[int | None]
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    created_at: Mapped[datetime] = mapped_column(default=datetime.now)
    
    
def init_db():
    """Create the tables if they don't exist yet."""
    Base.metadata.create_all(engine)
    
def make_fingerprint(e):
    """A unique ID for an event, built by hashing all of its fields."""
    fields = ("time", "host", "event_type", "user", "src_ip", "port", "detail")
    raw = "|".join(str(e.get(k))for k in fields)
    return hashlib.sha256(raw.encode()).hexdigest()

def save_events(session, events):
    """Save only events we haven't seen before. Returns how many were new."""
    existing = set(session.scalars(select(Event.fingerprint)))
    added = 0
    for e in events:
        fp = make_fingerprint(e)
        if fp in existing:
            continue
        existing.add(fp)
        session.add(Event(
            time =to_datetime(e["time"]),
            host=e["host"],
            event_type=e["event_type"],
            user =e["user"],
            src_ip = e["src_ip"],
            port = int(e["port"]) if e["port"] else None,
            detail=e["detail"],
            fingerprint=fp
        ))
        added += 1
    session.commit()
    return added
    

def load_all_events(session):
    """Read every stored event back out as dictionaries the detectors understand."""
    rows = session.scalars(select(Event).order_by(Event.time))
    return [
        {
            "time": r.time,
            "host": r.host,
            "event_type": r.event_type,
            "user": r.user,
            "src_ip": r.src_ip,
            "port": r.port,
            "detail": r.detail,
            
        }
        for r in rows
    ]
    

def save_alerts(session, alerts):
    """Replace the alerts table with the latest detection results."""
    session.execute(delete(Alert))
    for a in alerts:
        session.add(Alert(
            rule=a["rule"],
            severity=a["severity"],
            mitre=a["mitre"],
            src_ip=a.get("src_ip"),
            user=a.get("user"),
            command=a.get("command"),
            count=a.get("count"),
            first_seen=a.get("first_seen", a.get("time")),
            last_seen=a.get("last_seen", a.get("time")),
        ))
    session.commit()