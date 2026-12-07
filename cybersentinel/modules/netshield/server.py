# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""Read-only NetShield local Windows Firewall dashboard."""
import argparse
import hmac
import hashlib
import json
import os
import subprocess
import sqlite3
from contextlib import closing
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

HERE = Path(__file__).resolve().parent
MAX_OUTPUT = 4_000_000
STATIC = {"/":("index.html","text/html"),"/app.css":("app.css","text/css"),"/app.js":("app.js","text/javascript")}

def snapshot():
    if os.name != "nt":
        raise RuntimeError("Windows firewall telemetry requires Windows")
    result = subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",str(HERE/"snapshot.ps1")],
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=True)
    if len(result.stdout)>MAX_OUTPUT:
        raise RuntimeError("Snapshot exceeds size limit")
    data=json.loads(result.stdout.decode("utf-8-sig"))
    if not isinstance(data,dict) or not all(k in data for k in ("profiles","rules","interfaces","sessions","logs","captured_at")):
        raise RuntimeError("Invalid snapshot")
    return data

# Read only a bounded tail, using the profile paths from the trusted local snapshot.
LOG_TAIL_BYTES = 128 * 1024
LOG_HEADER_BYTES = 32 * 1024

def read_firewall_log(path):
    with path.open("rb") as fh:
        stat = os.fstat(fh.fileno())
        head = fh.read(LOG_HEADER_BYTES).decode("utf-8-sig", errors="replace")
        fields = None
        for line in head.splitlines():
            if line.startswith("#Fields:"):
                fields = line.split(":", 1)[1].lower().split()
                break
        required = {"date", "time", "action", "protocol", "src-ip", "dst-ip"}
        if not fields or not required.issubset(fields):
            raise ValueError("Unrecognized firewall log header")
        start = max(0, stat.st_size - LOG_TAIL_BYTES)
        if start:
            fh.seek(start - 1)
            previous = fh.read(1)
        else:
            previous = b"\n"
        fh.seek(start)
        tail = fh.read(LOG_TAIL_BYTES)
        file_key = f"{path}:{stat.st_dev}:{stat.st_ino}".encode("utf-8", errors="replace")
    lines = tail.splitlines(keepends=True)
    offset = start
    records = []
    for index, raw in enumerate(lines):
        position = offset
        offset += len(raw)
        if index == 0 and start and previous != b"\n":
            continue
        if not raw.endswith(b"\n"):
            continue  # a line is still being written
        line = raw.decode("utf-8-sig", errors="replace").strip()
        if not line or line.startswith("#"):
            continue
        values = line.split()
        if len(values) != len(fields):
            continue
        row = dict(zip(fields, values))
        if row["action"] not in ("ALLOW", "DROP"):
            continue
        event_id = hashlib.sha256(file_key + str(position).encode() + raw).hexdigest()[:32]
        records.append({
            "id": event_id, "time": row["date"]+" "+row["time"],
            "action": row["action"], "protocol": row["protocol"],
            "source": row["src-ip"], "destination": row["dst-ip"],
            "source_port": row.get("src-port", "-"), "destination_port": row.get("dst-port", "-"),
            "direction": row.get("path", "-"),
        })
    return records[-400:]

def live_firewall_logs(profile_section):
    captured = datetime.now(timezone.utc).isoformat()
    if not profile_section or profile_section.get("status") != "available":
        return {"captured_at": captured, "logs": {"status": "unavailable", "data": [], "reason": "Firewall profiles unavailable"}}
    paths = set()
    for profile in profile_section.get("data", []):
        if profile.get("log_allowed") == "True" or profile.get("log_blocked") == "True":
            value = profile.get("log_path")
            if isinstance(value, str) and value:
                path = Path(value)
                if path.is_absolute() and not value.startswith(("\\", "//")):
                    paths.add(path)
    records = []
    readable = 0
    for path in sorted(paths, key=str)[:3]:
        try:
            records.extend(reversed(read_firewall_log(path)))
            readable += 1
        except (OSError, ValueError):
            continue
    if not readable:
        reason = "Logging not enabled or no local log paths" if not paths else "Configured native log not yet readable"
        return {"captured_at": captured, "logs": {"status": "unavailable", "data": [], "reason": reason}}
    records.sort(key=lambda r: r["time"], reverse=True)
    sample = {"allowed": sum(r["action"]=="ALLOW" for r in records),
              "denied": sum(r["action"]=="DROP" for r in records),
              "sampled_files": readable, "configured_files": len(paths),
              "items": records[:200]}
    return {"captured_at": captured, "logs": {"status": "available", "data": [sample]}}

NATIVE_INVENTORY = frozenset(("rule", "nat", "objects", "zones", "apps", "dns", "vpn", "audit"))
SOC_INVENTORY = frozenset(("ips", "threats", "intel"))

def inventory_result(rows):
    return {"status": "available", "data": rows, "captured_at": datetime.now(timezone.utc).isoformat()}

def inventory_unavailable(reason):
    return {"status": "unavailable", "data": [], "reason": reason, "captured_at": datetime.now(timezone.utc).isoformat()}

def native_inventory(section, rule_id=""):
    if section not in NATIVE_INVENTORY:
        raise ValueError("Unknown inventory")
    if os.name != "nt":
        return inventory_unavailable("Requires Windows")
    args = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(HERE/"inventory.ps1"), "-Section", section]
    if section == "rule":
        args.extend(("-RuleId", rule_id))
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=35, check=True)
    if len(result.stdout)>MAX_OUTPUT:raise RuntimeError("Inventory exceeds size limit")
    data=json.loads(result.stdout.decode("utf-8-sig"))
    if data.get("status") not in ("available","unavailable") or not isinstance(data.get("data"),list):
        raise RuntimeError("Invalid inventory response")
    return data

def soc_inventory(section, db_path=None):
    if section not in SOC_INVENTORY:
        raise ValueError("Unknown SOC inventory")
    db_path = Path(db_path) if db_path is not None else HERE.parents[1]/"data"/"live-monitor.db"
    if not db_path.is_file():
        return inventory_unavailable("Local CyberSentinel detection database unavailable")
    try:
        with closing(sqlite3.connect(db_path.resolve().as_uri()+"?mode=ro", uri=True, timeout=2)) as db:
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            if section == "intel":
                now=time.time()
                rows=[dict(r) for r in db.execute("SELECT address,source,confidence,expires_at FROM intel_indicators WHERE imported_at<=? AND expires_at>? ORDER BY confidence DESC,address LIMIT 500",(now,now))]
                result=inventory_result(rows)
                result["total"]=db.execute("SELECT COUNT(*) FROM intel_indicators WHERE imported_at<=? AND expires_at>?",(now,now)).fetchone()[0]
            else:
                rows=[dict(r) for r in db.execute("SELECT fingerprint,rule_id,severity,risk_score,created_at,status FROM findings ORDER BY created_at DESC LIMIT 100")]
                result=inventory_result(rows)
                result["total"]=db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
                result["severity"]={r[0]:r[1] for r in db.execute("SELECT severity,COUNT(*) FROM findings GROUP BY severity")}
            return result
    except (sqlite3.Error,OSError):
        return inventory_unavailable("CyberSentinel data or schema not readable")

# NetShield IDS/IPS evidence-only extension.
def read_ips_lab():
    path=Path(os.environ.get("LOCALAPPDATA",""))/"CyberSentinel"/"netshield-ips-lab.json"
    if not os.environ.get("LOCALAPPDATA"):return None
    try:
        with path.open("rb") as f:raw=f.read(65537)
        if len(raw)>65536:return None
        r=json.loads(raw)
        if not isinstance(r,dict) or r.get("schema")!=1 or r.get("scope")!="isolated loopback HTTP inspection lab":return None
        tests=r.get("tests")
        if r.get("state") not in ("starting","testing","passed","inconclusive") or not isinstance(tests,list) or len(tests)>4:return None
        specs=[("Benign baseline","detect",None,200,1),("Detection only","detect","NS-LAB-001",200,1),("Prevention","prevent","NS-LAB-001",403,0),("Benign recovery","prevent",None,200,1)]
        for t,(name,mode,signature,status,receipts) in zip(tests,specs):
            if not isinstance(t,dict) or t.get("name")!=name:return None
            if t.get("verified") is True and (t.get("mode")!=mode or t.get("signature")!=signature or t.get("status")!=status or t.get("origin_receipts")!=receipts):return None
        if r["state"]=="passed" and (len(tests)!=4 or any(t.get("verified") is not True for t in tests) or r.get("cleanup")!="complete"):return None
        return r
    except (OSError,ValueError,TypeError):return None

def ips_payload(value):
    try:p=json.loads(value)
    except (ValueError,TypeError):return {}
    if not isinstance(p,dict):return {}
    out={}
    for k in ("title","host","source_ip","destination_ip","risk_model","first_seen","last_seen"):
        v=p.get(k)
        if isinstance(v,str):out[k]=v[:240]
        elif type(v) in (int,float) and k in ("first_seen","last_seen"):out[k]=v
    for k in ("mitre","risk_reasons"):
        v=p.get(k)
        if isinstance(v,str):out[k]=[v[:400]]
        elif isinstance(v,list):out[k]=[s[:400] for s in v[:8] if isinstance(s,str)]
    if type(p.get("occurrence_count")) is int:out["occurrence_count"]=p["occurrence_count"]
    if isinstance(p.get("evidence_event_keys"),list):out["evidence_count"]=len(p["evidence_event_keys"])
    return out

_ips_original_inventory=soc_inventory
def soc_inventory(section,db_path=None):
    result=_ips_original_inventory(section,db_path)
    if section!="ips":return result
    result["lab"]=read_ips_lab()
    result["detail_status"]="unavailable"
    path=Path(db_path) if db_path is not None else HERE.parents[1]/"data"/"live-monitor.db"
    if result.get("status")!="available":return result
    try:
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
            db.execute("PRAGMA query_only=ON")
            if "payload" not in {r[1] for r in db.execute("PRAGMA table_info(findings)")}:return result
            rows=result["data"]
            if rows:
                keys=[r["fingerprint"] for r in rows]
                payloads=dict(db.execute("SELECT fingerprint,payload FROM findings WHERE fingerprint IN ("+",".join("?" for _ in keys)+")",keys))
                for row in rows:row.update(ips_payload(payloads.get(row["fingerprint"])))
            result["detail_status"]="available"
    except (sqlite3.Error,OSError):pass
    return result

# Application control evidence reader (no policy mutation).
def read_app_lab():
    if not os.environ.get("LOCALAPPDATA"):return None
    path=Path(os.environ["LOCALAPPDATA"])/"CyberSentinel/netshield-app-lab.json"
    try:
        with path.open("rb") as f:raw=f.read(65537)
        if len(raw)>65536:return None
        r=json.loads(raw)
        if not isinstance(r,dict) or r.get("schema")!=1 or r.get("scope")!="isolated Windows application policy lab":return None
        tests=r.get("tests")
        if r.get("state") not in ("testing","passed","inconclusive","cleanup_required") or not isinstance(tests,list) or len(tests)>5:return None
        expected=[("Target baseline","connected"),("Control baseline","connected"),("Target blocked","not_connected"),("Control unaffected","connected"),("Target restored","connected")]
        for t,(name,outcome) in zip(tests,expected):
            if not isinstance(t,dict) or t.get("name")!=name:return None
            if t.get("verified") is True and t.get("observed")!=outcome:return None
        if r["state"]=="passed" and (len(tests)!=5 or any(t.get("verified") is not True for t in tests) or r.get("cleanup")!="complete" or r.get("active_rule_verified") is not True):return None
        return r
    except (OSError,ValueError,TypeError):return None

_app_original_inventory=native_inventory
def native_inventory(section,rule_id=""):
    result=_app_original_inventory(section,rule_id)
    if section=="apps":result["app_lab"]=read_app_lab()
    return result

# DNS/web filtering prototype evidence, read-only.
def read_dns_lab():
    if not os.environ.get("LOCALAPPDATA"):return None
    try:
        with (Path(os.environ["LOCALAPPDATA"])/"CyberSentinel/netshield-dns-lab.json").open("rb") as f:raw=f.read(65537)
        if len(raw)>65536:return None
        r=json.loads(raw)
        if not isinstance(r,dict) or r.get("schema")!=1 or r.get("scope")!="isolated loopback DNS and HTTP filtering lab":return None
        tests=r.get("tests")
        specs=[("DNS allowed","allowed.netshield.test","DNS","A 127.0.0.1",None),("DNS denied","blocked.netshield.test","DNS","REFUSED",None),("DNS unknown","unknown.netshield.test","DNS","NXDOMAIN",None),("Web allowed","allowed.netshield.test","HTTP","200",1),("Web denied","blocked.netshield.test","HTTP","403",0),("Web recovery","allowed.netshield.test","HTTP","200",1)]
        if r.get("state") not in ("starting","testing","passed","inconclusive") or not isinstance(tests,list) or len(tests)>6:return None
        for t,(name,domain,protocol,outcome,receipts) in zip(tests,specs):
            if not isinstance(t,dict) or t.get("name")!=name or t.get("domain")!=domain or t.get("protocol")!=protocol:return None
            if t.get("verified") is True and (t.get("observed")!=outcome or t.get("origin_receipts")!=receipts):return None
        if r["state"]=="passed" and (len(tests)!=6 or any(t.get("verified") is not True for t in tests) or r.get("cleanup")!="complete"):return None
        return r
    except (OSError,ValueError,TypeError):return None

_dns_original_inventory=native_inventory
def native_inventory(section,rule_id=""):
    result=_dns_original_inventory(section,rule_id)
    if section=="dns":result["dns_lab"]=read_dns_lab()
    return result


# NetShield provider health integration.
def read_feed_health():
    base = os.environ.get("LOCALAPPDATA")
    if not base:
        return {}
    path = Path(base) / "CyberSentinel/threat-intelligence/feed-health.json"
    try:
        with path.open("rb") as f:
            raw = f.read(65537)
        if len(raw) > 65536:
            return {}
        value = json.loads(raw)
        if not isinstance(value, dict):
            return {}
        return {
            k: v for k, v in value.items()
            if k in ("Feodo Tracker", "Emerging Threats")
            and isinstance(v, dict)
        }
    except (OSError, ValueError):
        return {}

_health_original_inventory = soc_inventory

def soc_inventory(section, db_path=None):
    result = _health_original_inventory(section, db_path)
    if section == "intel":
        result["feed_health"] = read_feed_health()
    return result

def reputation_page(offset, limit, query, db_path=None):
    path=Path(db_path) if db_path is not None else HERE.parents[1]/"data"/"live-monitor.db"
    now=time.time()
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        where=" WHERE imported_at<=? AND expires_at>? AND (instr(lower(address),lower(?))>0 OR instr(lower(source),lower(?))>0)"
        args=(now,now,query,query)
        total=db.execute("SELECT COUNT(*) FROM intel_indicators"+where,args).fetchone()[0]
        rows=[dict(r) for r in db.execute("SELECT address,source,confidence,expires_at FROM intel_indicators"+where+" ORDER BY confidence DESC,address,source LIMIT ? OFFSET ?",(*args,limit,offset))]
    return {**inventory_result(rows),"total":total,"offset":offset,"limit":limit}


def read_reputation_lab():
    path = Path(os.environ.get("LOCALAPPDATA", "")) / "CyberSentinel/netshield-reputation-lab.txt"
    try:
        with path.open("rb") as f:
            raw = f.read(65537)
        if len(raw) > 65536:
            return None
        log = raw.decode("utf-16" if raw.startswith(b"\xff\xfe") else "utf-8-sig")
        checks = [
            "PASS: baseline connectivity",
            "PASS: listed test IP blocked with rule counter evidence",
            "PASS: unlisted control IP allowed",
            "PASS: connectivity restored",
            "PASS: lab cleanup complete"
        ]
        import re
        counter = re.search(r"\b([1-9]\d*)\s+([1-9]\d*)\s+DROP\b.*198\.18\.77\.2", log)
        if not counter or not all(x in log for x in checks):
            return None
        if "REPUTATION ENFORCEMENT PRIMITIVE: 5/5 PASSED" not in log:
            return None
        return {
            "passed": 5,
            "total": 5,
            "packets": int(counter.group(1)),
            "bytes": int(counter.group(2)),
            "captured_at": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(),
            "scope": "Isolated Linux firewall laboratory"
        }
    except (OSError, ValueError):
        return None

_reputation_evidence_inventory = soc_inventory

def soc_inventory(section, db_path=None):
    result = _reputation_evidence_inventory(section, db_path)
    if section == "intel":
        result["reputation_lab"] = read_reputation_lab()
    return result

class InventoryCache:
    def __init__(self):
        self.lock=threading.Lock()
        self.data={}
    def get(self, section, rule_id=""):
        key=(section,rule_id)
        with self.lock:
            entry=self.data.get(key)
            if entry and time.monotonic()-entry[0]<30:return entry[1]
            result=soc_inventory(section) if section in SOC_INVENTORY else native_inventory(section,rule_id)
            if len(self.data)>=64:self.data.pop(next(iter(self.data)))
            self.data[key]=(time.monotonic(),result)
            return result

class SnapshotCache:
    def __init__(self,provider=snapshot,ttl=20):
        self.provider=provider
        self.ttl=ttl
        self.lock=threading.Lock()
        self.data=None
        self.updated=float("-inf")
    def get(self):
        with self.lock:
            if self.data is None or time.monotonic()-self.updated>=self.ttl:
                self.data=self.provider()
                self.updated=time.monotonic()
            return self.data

def read_policy_lab(path=None):
    if path is None:
        base=os.environ.get("LOCALAPPDATA")
        if not base:return {"status":"unavailable","reason":"No local policy lab evidence."}
        path=Path(base)/"CyberSentinel"/"netshield-policy-lab.json"
    try:
        with Path(path).open("rb") as f:raw=f.read(262145)
        if len(raw)>262144:raise ValueError("Evidence too large")
        evidence=json.loads(raw.decode("utf-8-sig"))
        if not isinstance(evidence,dict) or evidence.get("schema")!=1 or not isinstance(evidence.get("phases"),list):raise ValueError("Invalid lab evidence")
        phases=evidence["phases"]
        if len(phases)>3 or any(not isinstance(p,dict) or p.get("phase") not in ("baseline","rule_enabled","rule_removed") or p.get("result") not in ("connected","not_connected","unexpected_response") for p in phases):
            raise ValueError("Invalid phases")
        if evidence.get("status")=="validated":
            expected={"baseline":"connected","rule_enabled":"not_connected","rule_removed":"connected"}
            if {p["phase"]:p["result"] for p in phases}!=expected or evidence.get("cleanup")!="removed" or evidence.get("active_rule_verified") is not True:
                raise ValueError("Incomplete validation")
        return {"status":"available","evidence":evidence}
    except (OSError,ValueError,UnicodeError):
        return {"status":"unavailable","reason":"No readable local policy lab evidence."}

# NetShield dedicated network command endpoints v1 (read-only).
def network_intel(rows, db_path=None):
    import ipaddress
    path=Path(db_path) if db_path is not None else HERE.parents[1]/"data"/"live-monitor.db"
    if not path.is_file():return {"status":"unavailable","checked":0}
    try:
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
            db.execute("PRAGMA query_only=ON")
            now=time.time()
            items=db.execute("SELECT address,source,confidence FROM intel_indicators WHERE imported_at<=? AND expires_at>? ORDER BY confidence DESC LIMIT 50001",(now,now)).fetchall()
        partial=len(items)>50000
        # Index CIDRs by prefix length; no quadratic scan of indicator lists.
        index={}
        for value,source,confidence in items[:50000]:
            try:n=ipaddress.ip_network(value,strict=False)
            except (ValueError,TypeError):continue
            index.setdefault((n.version,n.prefixlen),{}).setdefault(int(n.network_address), (str(value),str(source),confidence))
        prefixes={v:[(p,d) for (version,p),d in index.items() if version==v] for v in (4,6)}
        matched=0
        for row in rows:
            if row.get("protocol")!="TCP" or row.get("state")!="Established":continue
            try:
                ip=ipaddress.ip_address(row.get("remote_address","").split("%",1)[0])
                if ip.is_unspecified or ip.is_loopback:continue
            except (ValueError,AttributeError):continue
            row["intel_checked"]=True
            for prefix,lookup in sorted(prefixes[ip.version],reverse=True):
                shift=ip.max_prefixlen-prefix
                hit=lookup.get((int(ip)>>shift)<<shift)
                if hit:
                    row["intel_match"]={"indicator":hit[0],"source":hit[1],"confidence":hit[2]};matched+=1
                    break
        return {"status":"partial" if partial else "available","checked":sum(bool(r.get("intel_checked")) for r in rows),"matches":matched,"indicators":min(len(items),50000)}
    except (sqlite3.Error,OSError,ValueError,TypeError):return {"status":"unavailable","checked":0}

def network_command_source(section):
    if section not in ("sessions","vpn"):raise ValueError("Unknown network source")
    if os.name!="nt":raise RuntimeError("Requires Windows")
    result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",str(HERE/"network-command.ps1"),"-Section",section],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45,check=True)
    if len(result.stdout)>MAX_OUTPUT:raise ValueError("Network response exceeds size limit")
    value=json.loads(result.stdout.decode("utf-8-sig"))
    keys=("tcp","udp") if section=="sessions" else ("user_profiles","all_profiles","adapters")
    if not isinstance(value,dict) or not isinstance(value.get("captured_at"),str):raise ValueError("Invalid network response")
    datetime.fromisoformat(value["captured_at"].replace("Z","+00:00"))
    for k in keys:
        s=value.get(k)
        if not isinstance(s,dict) or s.get("status") not in ("available","unavailable") or not isinstance(s.get("data"),list):raise ValueError("Invalid network section")
        if section=="sessions" and s["status"]=="available":
            if len(s["data"])!=1 or not isinstance(s["data"][0].get("items"),list) or len(s["data"][0]["items"])>2000:raise ValueError("Invalid sockets")
    if section=="sessions":
        rows=[r for s in (value["tcp"],value["udp"]) if s["status"]=="available" for b in s["data"] for r in b["items"]]
        value["intel"]=network_intel(rows)
    value["status"]="available" if all(value[k]["status"]=="available" for k in keys) else "partial" if any(value[k]["status"]=="available" for k in keys) else "unavailable"
    return value

class NetworkCommandCache:
    def __init__(self,provider=network_command_source,ttl=12):
        self.provider=provider;self.ttl=ttl
        self.locks={s:threading.Lock() for s in ("sessions","vpn")}
        self.entries={}
    def get(self,section):
        with self.locks[section]:
            old=self.entries.get(section)
            if old and time.monotonic()-old[0]<self.ttl:return old[1]
            try:
                result=self.provider(section)
            except (RuntimeError,ValueError,OSError,TypeError,subprocess.SubprocessError):
                result={"status":"unavailable","reason":"Dedicated Windows network collection failed or timed out."}
            self.entries[section]=(time.monotonic(),result)
            return result


# NetShield Operations command center v2.
def operations_findings(offset=0,limit=25,severity="",search="",review="",db_path=None):
    path=Path(db_path) if db_path is not None else HERE.parents[1]/"data"/"live-monitor.db"
    if not path.is_file():return inventory_unavailable("Local SOC database unavailable")
    try:
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            columns={r[1] for r in db.execute("PRAGMA table_info(findings)")}
            if not {"fingerprint","rule_id","severity","risk_score","created_at","status","payload"}<=columns:
                return inventory_unavailable("Findings schema unavailable")
            where=" WHERE (?='' OR lower(severity)=?) AND (?='' OR lower(status)=?) AND (?='' OR instr(lower(coalesce(rule_id,'')||' '||coalesce(fingerprint,'')||' '||coalesce(payload,'')),lower(?))>0)"
            args=(severity,severity,review,review,search,search)
            total=db.execute("SELECT count(*) FROM findings").fetchone()[0]
            filtered=db.execute("SELECT count(*) FROM findings"+where,args).fetchone()[0]
            counts={str(r[0] or "unknown"):r[1] for r in db.execute("SELECT severity,count(*) FROM findings GROUP BY severity")}
            states={str(r[0] or "unknown"):r[1] for r in db.execute("SELECT status,count(*) FROM findings GROUP BY status")}
            top=[{"rule":str(r[0] or "unknown"),"count":r[1]} for r in db.execute("SELECT rule_id,count(*) FROM findings GROUP BY rule_id ORDER BY count(*) DESC,rule_id LIMIT 10")]
            rows=[]
            for r in db.execute("SELECT fingerprint,rule_id,severity,risk_score,created_at,status,payload FROM findings"+where+" ORDER BY created_at DESC,fingerprint LIMIT ? OFFSET ?",args+(limit,offset)):
                item=dict(r); raw=item.pop("payload");item.update(ips_payload(raw))
                try:
                    payload=json.loads(raw)
                    if isinstance(payload,dict):
                        keys=payload.get("evidence_event_keys")
                        if isinstance(keys,list):item["evidence_keys"]=[str(x)[:240] for x in keys[:8] if isinstance(x,(str,int))]
                except (ValueError,TypeError):pass
                rows.append(item)
            return {**inventory_result(rows),"total":total,"filtered":filtered,"offset":offset,"limit":limit,"severity":counts,"review":states,"top_rules":top}
    except (sqlite3.Error,OSError,ValueError,TypeError):
        return inventory_unavailable("SOC findings or schema not readable")

def operations_audit_source():
    if os.name!="nt":return inventory_unavailable("Requires Windows Security event log")
    try:
        result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",str(HERE/"operations-audit.ps1")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35,check=True)
        if len(result.stdout)>MAX_OUTPUT:raise ValueError("Audit response exceeds limit")
        data=json.loads(result.stdout.decode("utf-8-sig"))
        if not isinstance(data,dict) or data.get("status") not in ("available","unavailable") or not isinstance(data.get("data"),list) or len(data["data"])>200:raise ValueError("Invalid audit response")
        return data
    except (RuntimeError,ValueError,OSError,subprocess.SubprocessError):
        return inventory_unavailable("Security log collection failed or timed out")

def operations_query(query):
    offset=int(query.get("offset",["0"])[0]);limit=int(query.get("limit",["25"])[0])
    severity=query.get("severity",[""])[0];search=query.get("q",[""])[0];review=query.get("review",[""])[0]
    if not 0<=offset<=10000000 or not 1<=limit<=100 or severity not in ("","info","low","medium","high","critical") or len(search)>200 or len(review)>80:raise ValueError("Invalid filters")
    return offset,limit,severity,search,review


class Handler(BaseHTTPRequestHandler):
    def log_message(self,fmt,*args):
        pass
    def reply(self,code,value,mime="application/json"):
        if not isinstance(value,bytes):value=json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type",mime+"; charset=utf-8")
        self.send_header("Content-Length",str(len(value)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(value)
    def do_GET(self):
        if self.headers.get("Host")!=self.server.authority:
            return self.reply(403,{"error":"Invalid host"})
        path=urlsplit(self.path).path
        if path in STATIC:
            name,mime=STATIC[path]
            return self.reply(200,(HERE/name).read_bytes(),mime)
        supplied=self.headers.get("Authorization","")
        if not hmac.compare_digest(supplied.encode(),("Bearer "+self.server.token).encode()):
            return self.reply(401,{"error":"Invalid local access token"})
        if path not in ("/api/snapshot", "/api/live", "/api/policy-lab") and not path.startswith("/api/inventory/"):
            return self.reply(404,{"error":"Unknown route"})
        try:
            if path == "/api/policy-lab":
                return self.reply(200,read_policy_lab())
            if path=="/api/inventory/operations-findings":
                try: args=operations_query(parse_qs(urlsplit(self.path).query))
                except (ValueError,TypeError,IndexError):return self.reply(400,{"error":"Invalid operations filters"})
                return self.reply(200,operations_findings(*args))
            if path=="/api/inventory/operations-audit":
                return self.reply(200,self.server.operations_audit.get())
            if path in ("/api/inventory/network-sessions","/api/inventory/network-vpn"):
                return self.reply(200,self.server.network_command.get(path.rsplit("-",1)[1]))
            if path.startswith("/api/inventory/"):
                section=path.removeprefix("/api/inventory/")
                if section not in NATIVE_INVENTORY|SOC_INVENTORY:
                    return self.reply(404,{"error":"Unknown inventory section"})
                if section=="intel" and "offset" in parse_qs(urlsplit(self.path).query):
                    q=parse_qs(urlsplit(self.path).query)
                    try:
                        offset=int(q["offset"][0]); limit=int(q.get("limit",[100])[0]); search=q.get("q",[""])[0]
                        if not 0<=offset<=10000000 or not 1<=limit<=500 or len(search)>200: raise ValueError()
                    except (ValueError,TypeError):
                        return self.reply(400,{"error":"Invalid pagination"})
                    try: return self.reply(200,reputation_page(offset,limit,search))
                    except (sqlite3.Error,OSError): return self.reply(503,{"error":"Indicator database unavailable"})
                rule_id=""
                if section=="rule":
                    rule_id=parse_qs(urlsplit(self.path).query).get("id",[""])[0]
                    cached=self.server.cache.data or {}
                    items=(cached.get("rules",{}).get("data") or [{}])[0].get("items",[])
                    if not rule_id or len(rule_id)>400 or rule_id.startswith("-") or not any(r.get("id")==rule_id for r in items):
                        return self.reply(400,{"error":"Rule is not in the loaded snapshot"})
                return self.reply(200,self.server.inventory.get(section,rule_id))
            if path == "/api/live":
                cached = self.server.cache.data
                if cached is None:
                    return self.reply(503, {"error": "Load initial firewall snapshot first"})
                return self.reply(200, live_firewall_logs(cached.get("profiles")))
            return self.reply(200,self.server.cache.get())
        except (RuntimeError,ValueError,OSError,subprocess.SubprocessError):
            return self.reply(503,{"error":"Windows firewall snapshot unavailable. Check PowerShell privileges and retry."})
    def do_POST(self):
        return self.reply(405,{"error":"Read-only dashboard; no firewall modifications enabled"})

def make_server(token,port=8772,provider=snapshot):
    if len(token)<24:raise ValueError("Existing CyberSentinel token missing or invalid")
    server=ThreadingHTTPServer(("127.0.0.1",port),Handler)
    server.authority="127.0.0.1:"+str(server.server_port)
    server.token=token
    server.cache=SnapshotCache(provider)
    server.inventory=InventoryCache()
    server.network_command=NetworkCommandCache()
    server.operations_audit=SnapshotCache(operations_audit_source,ttl=20)
    return server

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=8772)
    args=parser.parse_args()
    token=(Path(os.environ["LOCALAPPDATA"])/"CyberSentinel/soc-dashboard.token").read_text(encoding="utf-8-sig").strip()
    server=make_server(token,args.port)
    print("CyberSentinel NetShield: http://"+server.authority,flush=True)
    print("Read-only Windows Firewall dashboard. No firewall rules or logging settings changed.",flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()

if __name__=="__main__":main()
