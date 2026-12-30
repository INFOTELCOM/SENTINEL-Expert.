from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, Any
from pathlib import Path
import sqlite3, json, os, uuid, ipaddress, socket, csv, io, asyncio, urllib.request, urllib.error, urllib.parse, re, hashlib
from datetime import datetime, timezone
import subprocess, shutil
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from security_engine import analyze_url, risk_score, detect_event
from password_security import analyze_password
from hash_audit import audit_algorithm, audit_hash
from sentinel_osint import (
    valid_domain, get_subdomains, geolocate_hosts,
    detect_technologies, check_password_pwned, check_email_breaches
)


BASE = Path(__file__).resolve().parent
DB = Path(os.getenv("SENTINEL_DB", str(BASE / "sentinel.db")))
ENROLLMENT_TOKEN = os.getenv("SENTINEL_ENROLLMENT_TOKEN", "local-dev-change-me")
AGENT_TOKENS = {}
app = FastAPI(title="SENTINEL Expert API", version="0.2.0",
              description="Inventaire et visibilité sécurité pour équipements autorisés.")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

def now():
    return datetime.now(timezone.utc).isoformat()

def conn():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    with conn() as c:
        c.executescript((BASE / "schema.sql").read_text(encoding="utf-8"))
        # SENTINEL_GEOPHYSICAL_SCHEMA_V1: migration additive et idempotente.
        columns = {row["name"] for row in c.execute("PRAGMA table_info(assets)").fetchall()}
        migrations = {
            "latitude": "REAL",
            "longitude": "REAL",
            "location_accuracy_m": "REAL",
            "location_source": "TEXT",
            "location_updated_at": "TEXT",
        }
        for column, declaration in migrations.items():
            if column not in columns:
                c.execute(f"ALTER TABLE assets ADD COLUMN {column} {declaration}")
        # SENTINEL_NMAP_SCAN_ID_V1 : migration additive et idempotente.
        port_scan_columns = {row['name'] for row in c.execute("PRAGMA table_info(port_scans)").fetchall()}
        if "scan_id" not in port_scan_columns:
            c.execute("ALTER TABLE port_scans ADD COLUMN scan_id INTEGER")

        # SENTINEL_NMAP_SERVICE_VERSION_V1
        port_scan_columns = {row["name"] for row in c.execute("PRAGMA table_info(port_scans)").fetchall()}
        service_migrations = {
            "service_version": "TEXT",
            "product": "TEXT",
            "extrainfo": "TEXT",
            "cpe": "TEXT",
        }
        for column, declaration in service_migrations.items():
            if column not in port_scan_columns:
                c.execute(f"ALTER TABLE port_scans ADD COLUMN {column} {declaration}")
init_db()

def rowdict(r):
    d = dict(r)
    for k in ("mac_addresses","interfaces_json","hardware_json","software_json","listening_ports_json"):
        if k in d:
            try: d[k.replace("_json","")] = json.loads(d[k] or "[]")
            except Exception: d[k.replace("_json","")] = []
            del d[k]
    return d

class Enroll(BaseModel):
    enrollment_token: str
    hostname: str
    os_name: str = ""
    os_version: str = ""
    architecture: str = ""
    primary_ip: str = ""
    mac_addresses: list[str] = []
    interfaces: list[dict] = []
    hardware: dict = {}
    software: list[dict] = []
    listening_ports: list[dict] = []
    uptime_seconds: int = 0
    boot_time: Optional[float] = None
    cpu_percent: float = 0
    memory_percent: float = 0
    disk_percent: float = 0
    site: str = ""
    subnet: str = ""
    events: list[dict] = []
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    location_accuracy_m: Optional[float] = None
    location_source: Optional[str] = None

class Heartbeat(BaseModel):
    hostname: str
    primary_ip: str = ""
    uptime_seconds: int = 0
    boot_time: Optional[float] = None
    cpu_percent: float = 0
    memory_percent: float = 0
    disk_percent: float = 0
    listening_ports: list[dict] = []
    events: list[dict] = []
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    location_accuracy_m: Optional[float] = None
    location_source: Optional[str] = None

def save_events(asset_id, events):
    with conn() as c:
        for e in events[:100]:
            c.execute("""INSERT INTO events(asset_id,timestamp,source,severity,event_type,message,evidence_json)
                         VALUES(?,?,?,?,?,?,?)""",
                      (asset_id, e.get("timestamp",now()), e.get("source","agent"),
                       e.get("severity","info"), e.get("event_type","system"),
                       str(e.get("message",""))[:2000], json.dumps(e.get("evidence",{}))[:8000]))

def _sentinel_geo_values(payload, timestamp):
    """Valide les coordonnÃ©es envoyÃ©es par l'agent; aucune position n'est dÃ©duite de l'IP."""
    try:
        latitude = float(payload.get("latitude"))
        longitude = float(payload.get("longitude"))
        if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
            return (None, None, None, None, None)
    except (TypeError, ValueError):
        return (None, None, None, None, None)
    try:
        accuracy = float(payload.get("location_accuracy_m")) if payload.get("location_accuracy_m") is not None else None
        if accuracy is not None and accuracy < 0:
            accuracy = None
    except (TypeError, ValueError):
        accuracy = None
    source = str(payload.get("location_source") or "windows_geolocation")[:64]
    return (latitude, longitude, accuracy, source, timestamp)

def save_asset(asset_id, p, source):
    t = now()
    geo_values = _sentinel_geo_values(p, t)
    with conn() as c:
        old = c.execute("SELECT first_seen FROM assets WHERE id=?", (asset_id,)).fetchone()
        first = old["first_seen"] if old else t
        c.execute("""INSERT INTO assets
        (id,hostname,os_name,os_version,architecture,primary_ip,mac_addresses,interfaces_json,hardware_json,
         software_json,listening_ports_json,uptime_seconds,boot_time,cpu_percent,memory_percent,disk_percent,
         site,subnet,status,first_seen,last_seen,source,latitude,longitude,location_accuracy_m,location_source,location_updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET hostname=excluded.hostname, os_name=excluded.os_name,
        os_version=excluded.os_version, architecture=excluded.architecture, primary_ip=excluded.primary_ip,
        mac_addresses=excluded.mac_addresses, interfaces_json=excluded.interfaces_json,
        hardware_json=excluded.hardware_json, software_json=excluded.software_json,
        listening_ports_json=excluded.listening_ports_json, uptime_seconds=excluded.uptime_seconds,
        boot_time=excluded.boot_time,cpu_percent=excluded.cpu_percent,memory_percent=excluded.memory_percent,
        disk_percent=excluded.disk_percent,site=excluded.site,subnet=excluded.subnet,status='online',
        last_seen=excluded.last_seen,source=excluded.source,
        latitude=COALESCE(excluded.latitude,assets.latitude),
        longitude=COALESCE(excluded.longitude,assets.longitude),
        location_accuracy_m=CASE WHEN excluded.latitude IS NOT NULL AND excluded.longitude IS NOT NULL THEN excluded.location_accuracy_m ELSE assets.location_accuracy_m END,
        location_source=CASE WHEN excluded.latitude IS NOT NULL AND excluded.longitude IS NOT NULL THEN COALESCE(excluded.location_source,assets.location_source) ELSE assets.location_source END,
        location_updated_at=CASE WHEN excluded.latitude IS NOT NULL AND excluded.longitude IS NOT NULL THEN excluded.location_updated_at ELSE assets.location_updated_at END""",
        (asset_id,p.get("hostname","unknown"),p.get("os_name",""),p.get("os_version",""),
         p.get("architecture",""),p.get("primary_ip",""),json.dumps(p.get("mac_addresses",[])),
         json.dumps(p.get("interfaces",[])),json.dumps(p.get("hardware",{})),json.dumps(p.get("software",[])),
         json.dumps(p.get("listening_ports",[])),p.get("uptime_seconds",0),p.get("boot_time"),
         p.get("cpu_percent",0),p.get("memory_percent",0),p.get("disk_percent",0),
         p.get("site",""),p.get("subnet",""),"online",first,t,source,*geo_values))
    save_events(asset_id,p.get("events",[]))
    with conn() as c:
        for event in p.get("events",[])[:100]:
            for finding in detect_event(event):
                c.execute("INSERT INTO threat_findings(asset_id,rule,severity,mitre_attack,evidence_json,message,created_at) VALUES(?,?,?,?,?,?,?)",
                          (asset_id,finding["rule"],finding["severity"],finding["mitre_attack"],json.dumps(finding["evidence"]),finding["message"],now()))

@app.get("/", response_class=HTMLResponse)
def home():
    p = BASE.parent / "frontend" / "index.html"
    return p.read_text(encoding="utf-8")

@app.get("/api/health")
def health(): return {"status":"ok","product":"SENTINEL Expert","version":"0.2.0","time":now()}

@app.post("/api/agent/enroll")
def enroll(payload: Enroll):
    if payload.enrollment_token != ENROLLMENT_TOKEN:
        raise HTTPException(401,"Jeton d'enrôlement invalide")
    aid = str(uuid.uuid5(uuid.NAMESPACE_DNS, payload.hostname.lower()+"|"+payload.primary_ip))
    token = str(uuid.uuid4()) + str(uuid.uuid4())
    AGENT_TOKENS[token] = aid
    data = payload.model_dump()
    data.pop("enrollment_token",None)
    save_asset(aid,data,"agent")
    return {"asset_id":aid,"agent_token":token,"heartbeat_seconds":60}

@app.post("/api/agent/heartbeat")
def heartbeat(payload: Heartbeat, authorization: Optional[str] = Header(None)):
    token = (authorization or "").removeprefix("Bearer ").strip()
    aid = AGENT_TOKENS.get(token)
    if not aid: raise HTTPException(401,"Agent non authentifié. Réenrôlez-le.")
    data = payload.model_dump()
    # Préserver les données d'inventaire statiques collectées lors de l'enrôlement.
    with conn() as c:
        previous = c.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
    if previous:
        prev = rowdict(previous)
        data.update({
            "os_name": prev.get("os_name",""), "os_version": prev.get("os_version",""),
            "architecture": prev.get("architecture",""), "mac_addresses": prev.get("mac_addresses",[]),
            "interfaces": prev.get("interfaces",[]), "hardware": prev.get("hardware",{}),
            "software": prev.get("software",[]), "site": prev.get("site",""),
            "subnet": prev.get("subnet","")
        })
    save_asset(aid,data,"agent")
    return {"ok":True,"received_at":now()}

@app.get("/api/assets")
def assets():
    from datetime import datetime, timezone

    with conn() as c:
        rows = c.execute("SELECT * FROM assets ORDER BY last_seen DESC").fetchall()

    result = []
    for row in rows:
        item = rowdict(row)

        # Le d?lai de pr?sence concerne uniquement les agents SENTINEL.
        if item.get("source") == "agent":
            try:
                last_seen = datetime.fromisoformat(
                    str(item.get("last_seen", "")).replace("Z", "+00:00")
                )
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=timezone.utc)

                age = (
                    datetime.now(timezone.utc) -
                    last_seen.astimezone(timezone.utc)
                ).total_seconds()

                item["status"] = "online" if age <= 180 else "offline"

            except (TypeError, ValueError):
                # Ne pas inventer un statut si la date est invalide.
                pass

        result.append(item)

    return result

@app.get("/api/assets/{asset_id}")
def asset_detail(asset_id:str):
    with conn() as c:
        r=c.execute("SELECT * FROM assets WHERE id=?",(asset_id,)).fetchone()
        if not r: raise HTTPException(404,"Équipement introuvable")
        ev=c.execute("SELECT * FROM events WHERE asset_id=? ORDER BY timestamp DESC LIMIT 100",(asset_id,)).fetchall()
        scans=c.execute("SELECT * FROM port_scans WHERE asset_id=? ORDER BY scanned_at DESC LIMIT 300",(asset_id,)).fetchall()
    return {"asset":rowdict(r),"events":[dict(x) for x in ev],"port_scans":[dict(x) for x in scans],
            "cve_status":"catalogue local à synchroniser ; correspondance prudente",
            "risk_score":risk_score(rowdict(r),0,0,sum(1 for x in ev if x["severity"] in ("high","critical")))}

@app.get("/api/events")
def events(limit:int=200):
    with conn() as c: rows=c.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT ?",(min(limit,1000),)).fetchall()
    return [dict(r) for r in rows]




class PasswordStrengthRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


class HashAlgorithmAuditRequest(BaseModel):
    algorithm: str = Field(min_length=1, max_length=32)
    parameters: dict[str, int] = Field(default_factory=dict)


class HashFormatAuditRequest(BaseModel):
    hash_value: str = Field(min_length=1, max_length=4096)
    declared_algorithm: Optional[str] = Field(default=None, max_length=32)


class PasswordBreachCheck(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


class EmailBreachCheck(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class OSINTScanRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=253)


class URLCheck(BaseModel):
    url: str = Field(min_length=1, max_length=4096)

@app.post("/api/url/analyze")
def url_analyze(payload: URLCheck):
    result=analyze_url(payload.url)
    with conn() as c:
        c.execute("INSERT INTO url_analyses(url,verdict,score,confidence,result_json,created_at) VALUES(?,?,?,?,?,?)",
                  (payload.url,result["verdict"],result["score"],result["confidence"],json.dumps(result,ensure_ascii=False),now()))
    return result

@app.get("/api/url/history")
def url_history(limit:int=100):
    with conn() as c: rows=c.execute("SELECT * FROM url_analyses ORDER BY id DESC LIMIT ?",(max(1,min(limit,500)),)).fetchall()
    return [{**dict(r),"result":json.loads(r["result_json"])} for r in rows]

@app.get("/api/threat/findings")
def threat_findings(limit:int=200):
    with conn() as c: rows=c.execute("SELECT * FROM threat_findings ORDER BY id DESC LIMIT ?",(max(1,min(limit,1000)),)).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/audit/run/{asset_id}")
def run_audit(asset_id:str):
    with conn() as c:
        row=c.execute("SELECT * FROM assets WHERE id=?",(asset_id,)).fetchone()
        if not row: raise HTTPException(404,"Équipement introuvable")
        a=rowdict(row); findings=[]
        for p in a.get("listening_ports",[]):
            n=p.get("port")
            if n in (21,23,445,3389,5900,6379,9200,27017):
                findings.append({"severity":"high" if n in (23,5900,6379,27017) else "medium","check":"sensitive-listening-port","evidence":p,"recommendation":"Vérifier la nécessité du service, restreindre son exposition au réseau d'administration et appliquer le durcissement éditeur."})
        if not a.get("boot_time"): findings.append({"severity":"low","check":"boot-time-unavailable","evidence":{},"recommendation":"Activer la collecte de l'heure de démarrage pour distinguer uptime système et disponibilité de l'agent."})
        if not a.get("software"): findings.append({"severity":"info","check":"software-inventory-empty","evidence":{},"recommendation":"Vérifier les droits et la collecte de l'inventaire logiciel."})
        high=sum(1 for x in findings if x["severity"]=="high")
        score=risk_score(a,0,0,high)
        c.execute("INSERT INTO audit_runs(asset_id,created_at,score,level,findings_json) VALUES(?,?,?,?,?)",(asset_id,now(),score["score"],score["level"],json.dumps(findings,ensure_ascii=False)))
        rid=c.execute("SELECT last_insert_rowid()").fetchone()[0]
    return {"audit_id":rid,"asset_id":asset_id,"risk":score,"findings":findings,"scope":"contrôles locaux non destructifs ; pas de test d'exploitation"}

@app.get("/api/audit/history")
def audit_history(limit:int=100):
    with conn() as c: rows=c.execute("SELECT * FROM audit_runs ORDER BY id DESC LIMIT ?",(max(1,min(limit,500)),)).fetchall()
    return [{**dict(r),"findings":json.loads(r["findings_json"])} for r in rows]

@app.get("/api/risk/assets")
def asset_risks():
    output=[]
    for a in assets():
        with conn() as c:
            high=c.execute("SELECT COUNT(*) FROM threat_findings WHERE asset_id=? AND severity IN ('high','critical')",(a["id"],)).fetchone()[0]
        output.append({"asset_id":a["id"],"hostname":a["hostname"],"risk":risk_score(a,0,0,high)})
    return output

@app.post("/api/cve/sync/kev")
def sync_kev():
    """Importe le catalogue CISA KEV public ; aucune donnée d'actif n'est envoyée."""
    url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"SENTINEL-Expert/0.2"})
        with urllib.request.urlopen(req,timeout=25) as r: data=json.loads(r.read().decode("utf-8"))
        vulns=data.get("vulnerabilities",[])
        with conn() as c:
            for v in vulns:
                c.execute("INSERT INTO cve_catalog(cve_id,description,published,modified,kev,ransomware,vendor_project,product,raw_json) VALUES(?,?,?,?,1,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET description=excluded.description,modified=excluded.modified,kev=1,ransomware=excluded.ransomware,raw_json=excluded.raw_json",
                          (v.get("cveID"),v.get("shortDescription",""),v.get("dateAdded"),v.get("dateAdded"),1 if v.get("knownRansomwareCampaignUse")=="Known" else 0,v.get("vendorProject",""),v.get("product",""),json.dumps(v)))
            c.execute("INSERT INTO cve_sync_state(source,last_sync,item_count,status,message) VALUES('CISA-KEV',?,?,?,?) ON CONFLICT(source) DO UPDATE SET last_sync=excluded.last_sync,item_count=excluded.item_count,status=excluded.status,message=excluded.message",(now(),len(vulns),"ok","Catalogue CISA KEV synchronisé"))
        return {"source":"CISA KEV","imported":len(vulns),"synced_at":now()}
    except Exception as e:
        raise HTTPException(502,"Échec synchronisation CISA KEV : "+str(e)[:300])

@app.get("/api/cve/nvd/search")
def nvd_search(q:str, limit:int=20):
    """Recherche ponctuelle NVD par mot-clé. Le résultat n'est pas automatiquement attribué à un actif."""
    if len(q.strip())<3: raise HTTPException(400,"Saisissez au moins 3 caractères")
    limit=max(1,min(limit,20)); url="https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch="+urllib.parse.quote(q)+"&resultsPerPage="+str(limit)
    headers={"User-Agent":"SENTINEL-Expert/0.2"}
    api_key=os.getenv("NVD_API_KEY")
    if api_key: headers["apiKey"]=api_key
    try:
        req=urllib.request.Request(url,headers=headers)
        with urllib.request.urlopen(req,timeout=25) as r: data=json.loads(r.read().decode("utf-8"))
        out=[]
        for item in data.get("vulnerabilities",[]):
            c=item.get("cve",{}); metrics=c.get("metrics",{}); cvss=None; severity="unknown"
            for key in ("cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2"):
                if metrics.get(key):
                    metric=metrics[key][0].get("cvssData",{}); cvss=metric.get("baseScore"); severity=metric.get("baseSeverity",metrics[key][0].get("baseSeverity","unknown")); break
            desc=next((x.get("value","") for x in c.get("descriptions",[]) if x.get("lang")=="en"),"")
            out.append({"cve_id":c.get("id"),"description":desc,"cvss":cvss,"severity":severity,"published":c.get("published"),"modified":c.get("lastModified"),"source":"NVD","asset_match":"not_assessed"})
            with conn() as db:
                db.execute("INSERT INTO cve_catalog(cve_id,description,cvss,severity,published,modified,raw_json) VALUES(?,?,?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET description=excluded.description,cvss=excluded.cvss,severity=excluded.severity,modified=excluded.modified,raw_json=excluded.raw_json",(c.get("id"),desc,cvss,severity,c.get("published"),c.get("lastModified"),json.dumps(c)))
        return {"query":q,"total_results":data.get("totalResults",len(out)),"results":out,"matching_note":"Une recherche par mot-clé n'établit pas qu'un logiciel installé est vulnérable. Vérifier CPE, éditeur et plage de versions affectées."}
    except Exception as e: raise HTTPException(502,"Recherche NVD indisponible : "+str(e)[:250])

@app.get("/api/geospatial/map")
def geospatial_map():
    """Retourne sÃ©parÃ©ment les positions Windows des actifs et les positions IP OSINT approximatives."""
    with conn() as c:
        asset_rows = c.execute("""SELECT id,hostname,primary_ip,status,site,latitude,longitude,
            location_accuracy_m,location_source,location_updated_at,last_seen,source
            FROM assets ORDER BY last_seen DESC""").fetchall()
        scan_rows = c.execute("SELECT id,domain,result_json,created_at FROM osint_scans ORDER BY id DESC LIMIT 100").fetchall()

    equipment = []
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)

    for row in asset_rows:
        item = dict(row)

        # Même logique de présence que /api/assets : seuil de 180 secondes.
        if item.get("source") == "agent" and item.get("last_seen"):
            try:
                seen = datetime.fromisoformat(str(item["last_seen"]).replace("Z", "+00:00"))
                if seen.tzinfo is None:
                    seen = seen.replace(tzinfo=timezone.utc)
                age = (now - seen).total_seconds()
                item["status"] = "online" if age <= 180 else "offline"
            except (TypeError, ValueError):
                pass

        try:
            lat = float(item["latitude"]) if item.get("latitude") is not None else None
            lon = float(item["longitude"]) if item.get("longitude") is not None else None
            if lat is not None and not -90 <= lat <= 90: lat = None
            if lon is not None and not -180 <= lon <= 180: lon = None
        except (TypeError, ValueError):
            lat = lon = None
        item["latitude"] = lat
        item["longitude"] = lon
        item["has_location"] = lat is not None and lon is not None
        equipment.append(item)

    # Les scans sont lus du plus rÃ©cent au plus ancien; setdefault conserve la donnÃ©e la plus rÃ©cente par IP.
    osint_by_ip = {}
    for scan in scan_rows:
        try:
            result = json.loads(scan["result_json"] or "{}")
        except (TypeError, ValueError):
            continue
        for location in result.get("ip_locations") or []:
            if not isinstance(location, dict):
                continue
            ip = str(location.get("ip") or "")
            if not ip or ip in osint_by_ip:
                continue
            try:
                lat = float(location.get("latitude")) if location.get("latitude") is not None else None
                lon = float(location.get("longitude")) if location.get("longitude") is not None else None
                if lat is not None and not -90 <= lat <= 90: lat = None
                if lon is not None and not -180 <= lon <= 180: lon = None
            except (TypeError, ValueError):
                lat = lon = None
            osint_by_ip[ip] = {
                "ip": ip,
                "latitude": lat,
                "longitude": lon,
                "has_location": lat is not None and lon is not None,
                "hosts": location.get("hosts") or [],
                "city": location.get("city"),
                "region": location.get("region"),
                "country": location.get("country"),
                "isp": location.get("isp"),
                "org": location.get("org"),
                "domain": scan["domain"],
                "scan_id": scan["id"],
                "scanned_at": scan["created_at"],
                "geo_error": location.get("geo_error"),
            }

    osint = list(osint_by_ip.values())
    return {
        "equipment": equipment,
        "osint": osint,
        "summary": {
            "equipment_total": len(equipment),
            "equipment_geolocated": sum(1 for item in equipment if item["has_location"]),
            "osint_ip_total": len(osint),
            "osint_ip_geolocated": sum(1 for item in osint if item["has_location"]),
        },
        "notice": "La position Windows n'est affichÃ©e que si le fournisseur de localisation autorisÃ© la transmet. La gÃ©olocalisation IP OSINT est approximative et ne reprÃ©sente pas un GPS.",
    }


@app.get("/api/network/map")
def network_map():
    grouped={}
    for a in assets():
        key=(a.get("site") or "Site non renseigné",a.get("subnet") or "Sous-réseau non renseigné")
        grouped.setdefault(key,[]).append({"id":a["id"],"hostname":a["hostname"],"ip":a.get("primary_ip"),"status":a.get("status")})
    return [{"site":k[0],"subnet":k[1],"assets":v,"asset_count":len(v)} for k,v in grouped.items()]

@app.get("/api/cve/catalog")
def cve_catalog(limit:int=100, search:str=""):
    with conn() as c:
        if search:
            rows=c.execute("SELECT * FROM cve_catalog WHERE cve_id LIKE ? OR description LIKE ? ORDER BY kev DESC,published DESC LIMIT ?",(f"%{search}%",f"%{search}%",max(1,min(limit,500)))).fetchall()
        else: rows=c.execute("SELECT * FROM cve_catalog ORDER BY kev DESC,published DESC LIMIT ?",(max(1,min(limit,500)),)).fetchall()
    return [dict(r) for r in rows]

@app.get("/api/cve/status")
def cve_status():
    with conn() as c:
        rows=c.execute("SELECT * FROM cve_sync_state").fetchall(); count=c.execute("SELECT COUNT(*) FROM cve_catalog").fetchone()[0]
    return {"catalog_count":count,"sources":[dict(r) for r in rows],"matching_policy":"Le nom du logiciel seul ne confirme jamais une CVE. Les éléments KEV sont des indicateurs de menace, pas une preuve qu'un actif est vulnérable."}

@app.get("/api/exports/assets.xlsx")
def export_xlsx():
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
    except ImportError: raise HTTPException(501,"Installez openpyxl pour activer l'export Excel")
    wb=Workbook(); ws=wb.active; ws.title="Inventaire"
    fields=["hostname","primary_ip","os_name","os_version","status","site","uptime_seconds","cpu_percent","memory_percent","disk_percent","last_seen"]
    ws.append(fields)
    for a in assets(): ws.append([a.get(k,"") for k in fields])
    for cell in ws[1]: cell.font=Font(bold=True,color="FFFFFF"); cell.fill=PatternFill("solid",fgColor="173B46")
    for col in ws.columns:
        ws.column_dimensions[col[0].column_letter].width=min(32,max(14,max(len(str(x.value or "")) for x in col)+2))
    out=io.BytesIO(); wb.save(out); out.seek(0)
    return StreamingResponse(out,media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",headers={"Content-Disposition":"attachment; filename=sentinel-inventory.xlsx"})

@app.get("/api/exports/report.pdf")
def export_pdf():
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet
    except ImportError: raise HTTPException(501,"Installez reportlab pour activer l'export PDF")
    data=assets(); out=io.BytesIO(); doc=SimpleDocTemplate(out,pagesize=A4); styles=getSampleStyleSheet()
    story=[Paragraph("SENTINEL Expert — Rapport d'inventaire",styles["Title"]),Paragraph("Généré le "+now(),styles["Normal"]),Spacer(1,14),Paragraph(f"Équipements inventoriés : {len(data)}",styles["Heading2"])]
    rows=[["Machine","Adresse IP","Système","État","Dernière présence"]]
    rows += [[str(a.get("hostname",""))[:28],str(a.get("primary_ip","")),str(a.get("os_name",""))[:24],str(a.get("status","")),str(a.get("last_seen",""))[:19]] for a in data[:100]]
    table=Table(rows,repeatRows=1); table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#173B46")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("FONTSIZE",(0,0),(-1,-1),7),("VALIGN",(0,0),(-1,-1),"TOP")])); story.append(table)
    doc.build(story); out.seek(0)
    return StreamingResponse(out,media_type="application/pdf",headers={"Content-Disposition":"attachment; filename=sentinel-report.pdf"})

COMMON_PORTS = [21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,993,995,1433,1521,2049,3306,3389,5432,5900,5985,5986,6379,8080,8443,9200,27017]
SERVICE = {21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",135:"MS-RPC",139:"NetBIOS",143:"IMAP",443:"HTTPS",445:"SMB",3389:"RDP",5432:"PostgreSQL",3306:"MySQL",5900:"VNC",8080:"HTTP-alt",8443:"HTTPS-alt"}

def tcp_check(ip, port, timeout=.35):
    try:
        with socket.create_connection((ip,port),timeout=timeout): return True
    except (OSError,TimeoutError): return False

@app.post("/api/discovery/scan")
async def discovery_scan(payload: dict):
    cidr = payload.get("cidr", "")
    ports = payload.get("ports", COMMON_PORTS)

    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        raise HTTPException(400, "CIDR invalide")

    if net.num_addresses > 4096:
        raise HTTPException(400, "Limite MVP : 4096 adresses par scan")

    if isinstance(ports, str) and ports == "1-65535":
        port_count = 65535
    elif (
        isinstance(ports, list)
        and 0 < len(ports) <= 64
        and all(isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 65535 for x in ports)
    ):
        port_count = len(ports)
    else:
        raise HTTPException(400, "Liste de ports invalide")

    targets = (
        [net.network_address]
        if net.num_addresses == 1
        else list(net.hosts())
    )

    started = now()

    with conn() as c:
        cur = c.execute(
            "INSERT INTO scan_runs(started_at,scope,status) VALUES(?,?,?)",
            (started, cidr, "running")
        )
        run_id = cur.lastrowid

    results = []

    try:
        nmap_path = shutil.which("nmap")

        if not nmap_path:
            candidates = [
                Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
                Path(r"C:\Program Files\Nmap\nmap.exe"),
            ]
            nmap_path = next((str(p) for p in candidates if p.is_file()), None)

        if not nmap_path:
            raise RuntimeError("Nmap est introuvable sur cette machine.")

        # PHASE 1 : véritable découverte des hôtes répondants.
        discovery_command = [
            nmap_path,
            "-sn",
            "-n",
            "-PE",
            "-PS22,80,443,445,3389",
            "-PA80,443",
            "-oX",
            "-",
            *[str(ip) for ip in targets],
        ]

        discovery = await asyncio.to_thread(
            subprocess.run,
            discovery_command,
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
        )

        if discovery.returncode != 0:
            detail = (discovery.stderr or discovery.stdout or "Erreur découverte Nmap").strip()
            raise RuntimeError(detail[:1000])

        discovery_root = ET.fromstring(discovery.stdout)
        discovered = {}

        for host in discovery_root.findall("host"):
            status = host.find("status")

            if status is None or status.get("state") != "up":
                continue

            address = next(
                (
                    item.get("addr")
                    for item in host.findall("address")
                    if item.get("addrtype") in ("ipv4", "ipv6")
                ),
                None,
            )

            if not address:
                continue

            try:
                parsed_ip = ipaddress.ip_address(address)
            except ValueError:
                continue

            if parsed_ip not in net:
                continue

            hostname_node = host.find("./hostnames/hostname")
            hostname = (
                hostname_node.get("name")
                if hostname_node is not None
                else None
            )

            discovered[address] = hostname or address

        discovered_ips = list(discovered.keys())

        # PHASE 2 : enregistrer les nouveaux équipements.
        with conn() as c:
            asset_by_ip = {
                row["primary_ip"]: row["id"]
                for row in c.execute(
                    "SELECT id, primary_ip FROM assets WHERE primary_ip IS NOT NULL"
                ).fetchall()
            }

        for address, hostname in discovered.items():
            # Ne jamais écraser l'inventaire d'un agent existant.
            if address in asset_by_ip:
                continue

            asset_id = str(
                uuid.uuid5(
                    uuid.NAMESPACE_DNS,
                    "sentinel-discovery|" + address
                )
            )

            save_asset(
                asset_id,
                {
                    "hostname": hostname,
                    "primary_ip": address,
                    "subnet": str(net),
                    "mac_addresses": [],
                    "interfaces": [],
                    "hardware": {},
                    "software": [],
                    "listening_ports": [],
                    "events": [],
                },
                "discovery",
            )

        # Recharger les identifiants après création des équipements.
        with conn() as c:
            asset_by_ip = {
                row["primary_ip"]: row["id"]
                for row in c.execute(
                    "SELECT id, primary_ip FROM assets WHERE primary_ip IS NOT NULL"
                ).fetchall()
            }

        # PHASE 3 : scan des ports uniquement sur les hôtes détectés.
        if discovered_ips:
            ports_arg = (
                ports
                if isinstance(ports, str)
                else ",".join(str(p) for p in ports)
            )

            command = [
                nmap_path,
                "-sT",
                "-sV",
                "--version-light",
                "-n",
                "-Pn",
                "-p",
                ports_arg,
                "-oX",
                "-",
                *discovered_ips,
            ]

            completed = await asyncio.to_thread(
                subprocess.run,
                command,
                capture_output=True,
                text=True,
                timeout=14400,
                check=False,
            )

            if completed.returncode != 0:
                detail = (
                    completed.stderr or completed.stdout or "Erreur Nmap"
                ).strip()
                raise RuntimeError(detail[:1000])

            root = ET.fromstring(completed.stdout)

            with conn() as c:
                for host in root.findall("host"):
                    address = next(
                        (
                            item.get("addr")
                            for item in host.findall("address")
                            if item.get("addrtype") in ("ipv4", "ipv6")
                        ),
                        None,
                    )

                    if not address or address not in discovered:
                        continue

                    opened = []

                    for port_node in host.findall("./ports/port"):
                        state_node = port_node.find("state")

                        if state_node is None or state_node.get("state") != "open":
                            continue

                        port_number = int(port_node.get("portid"))
                        protocol = port_node.get("protocol", "tcp")
                        service_node = port_node.find("service")

                        service_name = (
                            service_node.get("name")
                            if service_node is not None
                            else None
                        )

                        service_name = service_name or SERVICE.get(
                            port_number, "unknown"
                        )

                        service_version = (
                            service_node.get("version")
                            if service_node is not None else None
                        )
                        product = (
                            service_node.get("product")
                            if service_node is not None else None
                        )
                        extrainfo = (
                            service_node.get("extrainfo")
                            if service_node is not None else None
                        )
                        cpe = (
                            next(
                                (
                                    node.text
                                    for node in service_node.findall("cpe")
                                    if node.text
                                ),
                                None,
                            )
                            if service_node is not None else None
                        )

                        item = {
                            "port": port_number,
                            "protocol": protocol,
                            "state": "open",
                            "service": service_name,
                            "product": product,
                            "version": service_version,
                            "extrainfo": extrainfo,
                            "cpe": cpe,
                        }

                        opened.append(item)

                        c.execute(
                            """
                            INSERT INTO port_scans
                            (asset_id, scan_id, target_ip, port, protocol, state,
                             service, service_version, product, extrainfo, cpe, scanned_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                asset_by_ip.get(address),
                                run_id,
                                address,
                                port_number,
                                protocol,
                                "open",
                                service_name,
                                service_version,
                                product,
                                extrainfo,
                                cpe,
                                now(),
                            ),
                        )

                    results.append({
                        "ip": address,
                        "hostname": discovered[address],
                        "asset_id": asset_by_ip.get(address),
                        "ports": opened,
                    })

        # Inclure également les équipements actifs sans port ouvert.
        result_ips = {item["ip"] for item in results}

        for address, hostname in discovered.items():
            if address not in result_ips:
                results.append({
                    "ip": address,
                    "hostname": hostname,
                    "asset_id": asset_by_ip.get(address),
                    "ports": [],
                })

        results.sort(
            key=lambda item: int(ipaddress.ip_address(item["ip"]))
        )

        findings = sum(len(item["ports"]) for item in results)

        with conn() as c:
            c.execute(
                """
                UPDATE scan_runs
                SET finished_at=?, hosts_checked=?, ports_checked=?,
                    findings=?, status='completed'
                WHERE id=?
                """,
                (
                    now(),
                    len(targets),
                    len(discovered_ips) * port_count,
                    findings,
                    run_id,
                ),
            )

    except Exception as exc:
        with conn() as c:
            c.execute(
                "UPDATE scan_runs SET finished_at=?, status='failed' WHERE id=?",
                (now(), run_id),
            )

        raise HTTPException(
            502,
            f"Échec du scan Nmap : {str(exc)}"
        ) from exc

    return {
        "scan_id": run_id,
        "scope": cidr,
        "addresses_tested": len(targets),
        "hosts_checked": len(discovered_ips),
        "ports_per_host": port_count,
        "open_ports_found": sum(len(item["ports"]) for item in results),
        "discovered_hosts": len(discovered_ips),
        "results": results,
    }

@app.get("/api/exports/assets.json")
def export_json():
    return assets()

@app.get("/api/exports/assets.csv")
def export_csv():
    data=assets()
    out=io.StringIO()
    fields=["id","hostname","os_name","os_version","primary_ip","status","uptime_seconds","cpu_percent","memory_percent","disk_percent","first_seen","last_seen","source"]
    w=csv.DictWriter(out,fieldnames=fields); w.writeheader()
    for r in data: w.writerow({k:r.get(k,"") for k in fields})
    return StreamingResponse(iter([out.getvalue()]),media_type="text/csv",
                             headers={"Content-Disposition":"attachment; filename=sentinel-assets.csv"})



# ---------------------------------------------------------------------
# Password Security, Breach Intelligence et OSINT passif
# ---------------------------------------------------------------------

def _sentinel_safe_password_result(result: dict) -> dict:
    safe_keys = (
        "score", "strength", "risk_level", "risk", "length",
        "character_classes", "character_class_count", "entropy_bits",
        "entropy_note", "findings", "recommendations", "algorithm",
        "parameters", "confidence", "hash_required", "hash_stored",
        "cracking_performed"
    )
    safe = {key: result[key] for key in safe_keys if key in result}
    if "risk_level" not in safe and "risk" in safe:
        safe["risk_level"] = safe["risk"]
    return safe


def save_password_security_audit(audit_type: str, result: dict) -> int:
    """Persist only non-secret findings; never persist a password or raw hash."""
    safe = _sentinel_safe_password_result(result)
    risk = safe.get("risk_level") or "IndÃ©terminÃ©"
    details = dict(safe)
    details["risk_level"] = risk
    with conn() as c:
        cursor = c.execute(
            """
            INSERT INTO password_security_audits
            (audit_type, score, risk_level, algorithm, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (audit_type, safe.get("score"), risk, safe.get("algorithm"),
             json.dumps(details, ensure_ascii=False), now())
        )
        return cursor.lastrowid


@app.post("/api/password/analyze")
def password_strength_analyze(payload: PasswordStrengthRequest):
    try:
        result = _sentinel_safe_password_result(analyze_password(payload.password))
        audit_id = save_password_security_audit("password_strength", result)
        return {**result, "audit_id": audit_id, "password_stored": False}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/password/hash-audit")
def password_hash_algorithm_audit(payload: HashAlgorithmAuditRequest):
    try:
        result = _sentinel_safe_password_result(audit_algorithm(payload.algorithm, payload.parameters))
        audit_id = save_password_security_audit("hash_algorithm", result)
        return {**result, "audit_id": audit_id}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/password/hash-format-audit")
def password_hash_format_audit(payload: HashFormatAuditRequest):
    """Identify an encoded hash in memory; the supplied hash is never persisted."""
    try:
        raw_result = audit_hash(payload.hash_value, payload.declared_algorithm)
        result = _sentinel_safe_password_result(raw_result)
        audit_id = save_password_security_audit("hash_format", result)
        return {**result, "audit_id": audit_id, "hash_stored": False, "cracking_performed": False}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/password/audit-history")
def password_security_audit_history(limit: int = 50):
    limit = max(1, min(limit, 200))
    with conn() as c:
        rows = c.execute(
            "SELECT id, audit_type, score, risk_level, algorithm, details_json, created_at "
            "FROM password_security_audits ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item.pop("details_json"))
        except (TypeError, ValueError):
            item["details"] = {}
            item.pop("details_json", None)
        items.append(item)
    return {"count": len(items), "items": items}


def _sentinel_osint_authorized_public_domain(domain: str) -> list[str]:
    """Accept public domains and resolve only public addresses."""
    # OSINT passif : tous les domaines publics valides sont acceptés.
    try:
        records = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except OSError:
        raise HTTPException(status_code=400, detail="Le domaine ne possÃ¨de pas de rÃ©solution DNS exploitable.")
    addresses = set()
    for record in records:
        address = record[4][0].split("%")[0]
        try:
            ip = ipaddress.ip_address(address)
            if ip.is_global:
                addresses.add(str(ip))
        except ValueError:
            continue
    if not addresses:
        raise HTTPException(status_code=400, detail="Aucune adresse IP publique rÃ©solue pour ce domaine.")
    return sorted(addresses)


@app.post("/api/osint/scan")
def osint_scan(payload: OSINTScanRequest):
    domain = payload.domain.strip().lower().rstrip(".")
    if not valid_domain(domain):
        raise HTTPException(status_code=400, detail="Nom de domaine invalide.")
    resolved_ips = _sentinel_osint_authorized_public_domain(domain)
    discovery_error = None
    try:
        subdomains = get_subdomains(domain)
    except Exception:
        subdomains = []
        discovery_error = "Sources Certificate Transparency temporairement indisponibles."
    try:
        ip_locations = geolocate_hosts([domain, *subdomains])
    except Exception:
        ip_locations = {}
    try:
        technology_result = detect_technologies(domain)
    except Exception:
        technology_result = {"technologies": [], "security_headers": {}, "error": "Analyse technologique indisponible."}
    headers = technology_result.get("security_headers", {})
    result = {
        "domain": domain,
        "resolved_ips": resolved_ips,
        "subdomains": subdomains,
        "subdomain_count": len(subdomains),
        "ip_locations": ip_locations,
        "geolocation_notice": "La gÃ©olocalisation IP est approximative et ne garantit pas la position physique du serveur.",
        "discovery_error": discovery_error,
        "technologies": technology_result.get("technologies", []),
        "security_headers": headers,
        "missing_security_headers": [name for name, present in headers.items() if not present],
        "http_status": technology_result.get("status_code"),
        "technology_error": technology_result.get("error"),
        "notice": "Reconnaissance passive sur domaine autorisÃ©. Les noms issus des certificats ne prouvent pas que les hÃ´tes sont actifs."
    }
    with conn() as c:
        cursor = c.execute(
            "INSERT INTO osint_scans(domain, result_json, created_at) VALUES (?, ?, ?)",
            (domain, json.dumps(result, ensure_ascii=False), now())
        )
        result["scan_id"] = cursor.lastrowid
    return result


@app.get("/api/osint/history")
def osint_scan_history(limit: int = 30):
    limit = max(1, min(limit, 100))
    with conn() as c:
        rows = c.execute(
            "SELECT id, domain, result_json, created_at FROM osint_scans ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        try:
            item["result"] = json.loads(item.pop("result_json"))
        except (TypeError, ValueError):
            item["result"] = {}
            item.pop("result_json", None)
        items.append(item)
    return {"count": len(items), "items": items}


@app.post("/api/breach/password")
def password_breach_check(payload: PasswordBreachCheck):
    """HIBP Pwned Passwords: k-anonymity SHA-1 range lookup; no persistence."""
    try:
        return check_password_pwned(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=502, detail="Service de vÃ©rification des mots de passe indisponible.")


@app.post("/api/breach/email")
def email_breach_check(payload: EmailBreachCheck):
    """Orelys email breach lookup; no API key required and not persisted."""
    try:
        return check_email_breaches(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=502, detail="Service Orelys temporairement indisponible.")

@app.get("/api/scan-runs")
def scan_runs():
    with conn() as c: rows=c.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT 100").fetchall()
    return [dict(r) for r in rows]
