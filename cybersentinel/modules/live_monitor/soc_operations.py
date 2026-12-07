# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""Local, analyst-managed threat indicators and incident records."""
import argparse
import hashlib
import ipaddress
import json
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS intel_indicators (
    address TEXT NOT NULL, source TEXT NOT NULL,
    confidence INTEGER NOT NULL CHECK(confidence BETWEEN 0 AND 100),
    expires_at REAL NOT NULL, imported_at REAL NOT NULL,
    PRIMARY KEY(address, source)
);
CREATE TABLE IF NOT EXISTS intel_imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    imported_at REAL NOT NULL, item_count INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL,
    created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_findings (
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    fingerprint TEXT NOT NULL UNIQUE REFERENCES findings(fingerprint),
    PRIMARY KEY(incident_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS incident_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    action TEXT NOT NULL, note TEXT NOT NULL, occurred_at REAL NOT NULL
);
"""

def clean_text(value, limit):
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit:
        raise ValueError("Missing or oversized text")
    return value.strip()

def validated_indicators(items, clock):
    if not isinstance(items, list) or not 1 <= len(items) <= 5000:
        raise ValueError("Expected a JSON array of 1 to 5000 indicators")
    rows, seen = [], set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Indicator must be an object")
        value = clean_text(item["address"], 100)
        address = str(ipaddress.ip_network(value, strict=True) if "/" in value else ipaddress.ip_address(value))
        source = clean_text(item["source"], 200)
        confidence = item["confidence"]
        if type(confidence) is not int or not 0 <= confidence <= 100:
            raise ValueError("Confidence must be an integer 0 to 100")
        exp = datetime.fromisoformat(item["expires_at"].replace("Z","+00:00"))
        if exp.tzinfo is None or exp.timestamp() <= clock:
            raise ValueError("Expiration must be future and timezone-aware")
        if (address,source) in seen:
            raise ValueError("Duplicate indicator in import")
        seen.add((address,source))
        rows.append((address,source,confidence,exp.timestamp(),clock))
    return rows

def import_indicators(db, items, clock=None):
    clock = time.time() if clock is None else clock
    rows = validated_indicators(items, clock)
    db.execute("BEGIN IMMEDIATE")
    db.executemany("""INSERT INTO intel_indicators VALUES (?,?,?,?,?)
      ON CONFLICT(address,source) DO UPDATE SET confidence=excluded.confidence,
       expires_at=excluded.expires_at,imported_at=excluded.imported_at""",rows)
    checksum = hashlib.sha256(json.dumps(items,sort_keys=True).encode()).hexdigest()
    db.execute("INSERT INTO intel_imports(imported_at,item_count,content_sha256) VALUES (?,?,?)",
               (clock,len(rows),checksum))
    return len(rows)

def match_indicators(db, destination, clock):
    try:
        ip = ipaddress.ip_address(destination)
    except (ValueError, TypeError):
        return []
    # At most 129 indexed prefix lookups; no full table scan.
    candidates = [str(ip)] + [str(ipaddress.ip_network((ip, n), strict=False)) for n in range(ip.max_prefixlen+1)]
    sql = "SELECT address,source,confidence,expires_at FROM intel_indicators WHERE address IN (" + ",".join("?" for _ in candidates) + ") AND imported_at<=? AND expires_at>? ORDER BY source,address"
    return [dict(row) for row in db.execute(sql, (*candidates,clock,clock))]

def record_intel_match(db, event, rule, clock):
    matches = match_indicators(db,event["destination"],clock)
    if not matches:
        return 0
    address=str(ipaddress.ip_address(event["destination"]))
    fingerprint=hashlib.sha256(json.dumps(["intel-ip-v1",event["event_key"],address]).encode()).hexdigest()
    payload={"rule_id":"CS-LIVE-014",**rule,"host":event["host"],
        "destination_ip":address,"indicator_matches":matches,
        "matched_at":clock,"evidence_event_keys":[event["event_key"]],
        "risk_model":"local-indicator-v1",
        "risk_reasons":["Destination IP or CIDR membership match against an active analyst-imported indicator.",
                        "Source and confidence are supplied by the importer, not independently verified."],
        "status":"requires_review","automatic_response":False}
    result=db.execute("INSERT OR IGNORE INTO findings VALUES (?,?,?,?,?,?,?)",
        (fingerprint,"CS-LIVE-014",rule["severity"],rule["risk_score"],
         json.dumps(payload),datetime.fromtimestamp(clock,timezone.utc).isoformat(),"requires_review"))
    return result.rowcount

def history(db, case, action, note, clock):
    db.execute("INSERT INTO incident_history(incident_id,action,note,occurred_at) VALUES (?,?,?,?)",
               (case,action,note,clock))

def require_finding(db, fingerprint):
    if not db.execute("SELECT 1 FROM findings WHERE fingerprint=?",(fingerprint,)).fetchone():
        raise ValueError("Finding not found")
    if db.execute("SELECT 1 FROM incident_findings WHERE fingerprint=?",(fingerprint,)).fetchone():
        raise ValueError("Finding already linked to an incident")

def create_incident(db, title, fingerprint):
    title=clean_text(title,200)
    clock=time.time()
    db.execute("BEGIN IMMEDIATE")
    require_finding(db,fingerprint)
    case="CS-INC-"+uuid.uuid4().hex[:16]
    db.execute("INSERT INTO incidents VALUES (?,?,?,?,?)",(case,title,"open",clock,clock))
    db.execute("INSERT INTO incident_findings VALUES (?,?)",(case,fingerprint))
    history(db,case,"created","Initial finding: "+fingerprint,clock)
    return case

def add_finding(db, case, fingerprint):
    clock=time.time()
    db.execute("BEGIN IMMEDIATE")
    row=db.execute("SELECT status FROM incidents WHERE id=?",(case,)).fetchone()
    if not row or row["status"]=="closed":
        raise ValueError("Incident missing or closed")
    require_finding(db,fingerprint)
    db.execute("INSERT INTO incident_findings VALUES (?,?)",(case,fingerprint))
    db.execute("UPDATE incidents SET updated_at=? WHERE id=?",(clock,case))
    history(db,case,"finding_linked",fingerprint,clock)

TRANSITIONS={"open":{"investigating"},"investigating":{"resolved"},
             "resolved":{"closed","investigating"},"closed":set()}

def transition(db, case, status, note):
    note=clean_text(note,2000)
    clock=time.time()
    db.execute("BEGIN IMMEDIATE")
    row=db.execute("SELECT status FROM incidents WHERE id=?",(case,)).fetchone()
    if not row or status not in TRANSITIONS[row["status"]]:
        raise ValueError("Incident missing or invalid transition")
    db.execute("UPDATE incidents SET status=?,updated_at=? WHERE id=?",(status,clock,case))
    history(db,case,row["status"]+" -> "+status,note,clock)

def show_incident(db, case):
    row=db.execute("SELECT * FROM incidents WHERE id=?",(case,)).fetchone()
    if not row:
        raise ValueError("Incident not found")
    result=dict(row)
    result["findings"]=[dict(row) for row in db.execute(
       """SELECT f.fingerprint,f.rule_id,f.severity,f.risk_score,f.created_at
          FROM findings f JOIN incident_findings i ON i.fingerprint=f.fingerprint
          WHERE i.incident_id=? ORDER BY f.created_at""",(case,))]
    result["history"]=[dict(row) for row in db.execute(
        "SELECT action,note,occurred_at FROM incident_history WHERE incident_id=? ORDER BY id",(case,))]
    return result

def main():
    from monitor import LiveMonitor, DATABASE
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="command",required=True)
    a=commands.add_parser("intel-import"); a.add_argument("file",type=Path)
    commands.add_parser("intel-list")
    commands.add_parser("incident-list")
    a=commands.add_parser("finding-list");a.add_argument("--limit",type=int,default=20)
    a=commands.add_parser("incident-create");a.add_argument("fingerprint");a.add_argument("--title",required=True)
    a=commands.add_parser("incident-add");a.add_argument("id");a.add_argument("fingerprint")
    a=commands.add_parser("incident-show");a.add_argument("id")
    a=commands.add_parser("incident-transition");a.add_argument("id");a.add_argument("status",choices=TRANSITIONS);a.add_argument("--note",required=True)
    commands.add_parser("status")
    args=parser.parse_args()
    if not DATABASE.is_file():
        parser.error("Live database missing. Start the collector first.")
    engine=LiveMonitor(DATABASE)
    try:
        with closing(engine.connect()) as db, db:
            if args.command=="intel-import":
                if args.file.stat().st_size>5_000_000:
                    raise ValueError("Indicator file larger than 5 MB")
                result={"imported":import_indicators(db,json.loads(args.file.read_text(encoding="utf-8-sig")))}
            elif args.command=="intel-list":
                result=[dict(r) for r in db.execute("SELECT * FROM intel_indicators ORDER BY address,source")]
            elif args.command=="finding-list":
                if not 1 <= args.limit <= 200:
                    raise ValueError("Limit must be 1 to 200")
                result=[dict(r) for r in db.execute("SELECT fingerprint,rule_id,severity,risk_score,created_at,status FROM findings ORDER BY created_at DESC LIMIT ?",(args.limit,))]
            elif args.command=="incident-list":
                result=[dict(r) for r in db.execute("SELECT * FROM incidents ORDER BY updated_at DESC")]
            elif args.command=="incident-create":
                result={"id":create_incident(db,args.title,args.fingerprint)}
            elif args.command=="incident-add":
                add_finding(db,args.id,args.fingerprint);result={"id":args.id,"linked":True}
            elif args.command=="incident-transition":
                transition(db,args.id,args.status,args.note);result={"id":args.id,"status":args.status}
            elif args.command=="incident-show":
                result=show_incident(db,args.id)
            else:
                result={"active_indicators":db.execute("SELECT COUNT(*) FROM intel_indicators WHERE expires_at>?",(time.time(),)).fetchone()[0],
                    "intel_matches":db.execute("SELECT COUNT(*) FROM findings WHERE rule_id='CS-LIVE-014'").fetchone()[0],
                    "incident_counts":{r[0]:r[1] for r in db.execute("SELECT status,COUNT(*) FROM incidents GROUP BY status")},
                    "automatic_response":False}
        print(json.dumps(result,indent=2))
    except (ValueError,KeyError,TypeError,AttributeError,OSError) as exc:
        parser.error(str(exc))

if __name__=="__main__":
    main()
