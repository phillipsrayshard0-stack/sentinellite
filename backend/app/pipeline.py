import sys

from sqlalchemy.orm import Session

from app.db import engine, init_db, save_events, load_all_events, save_alerts
from app.detector import load_events, run_detections, format_alert
from app.rules import load_rules


def run(log_path):
    """Ingest a log file, then run detections over everything stored so far."""
    init_db()
    rules = load_rules()
    
    with Session(engine) as session:
        #1. Ingest: parse the file and store only new events
        file_events = load_events(log_path)
        added = save_events(session, file_events)
        skipped = len(file_events) - added
        print(f"Read {len(file_events)} events from {log_path}:"
              f"{added} new, {skipped} duplicates skipped")
    

        #2 Detect: run the rules over ALL stored events, not just this file
        all_events = load_all_events(session)
        alerts = run_detections(all_events, rules)
        
        #3. Store: save the alerts
        save_alerts(session, alerts)
        print(f"Database now hold {len(all_events)} events and {len(alerts)} alerts\n")
        
        for a in alerts:
            print(" " + format_alert(a))
            

if __name__ == "__main__":
    #Usage: python3 -m app.pipeline [path/to/logfile]
    path = sys.argv[1] if len(sys.argv) > 1 else "../sample_logs/auth.log"
    run(path)