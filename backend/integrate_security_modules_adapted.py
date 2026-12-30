from pathlib import Path
from datetime import datetime
import os, sys, sqlite3, shutil, subprocess

root = Path.home() / "Projects" / "SENTINEL-GITHUB-INTEGRATION" / "expert-v0.2.0"
backend = root / "backend"
frontend = root / "frontend"
app_path = backend / "app.py"
schema_path = backend / "schema.sql"
html_path = frontend / "index.html"
requirements_path = backend / "requirements.txt"

sys.path.insert(0, str(backend))

# PrÃ©flight fonctionnel local : aucun appel rÃ©seau et aucun secret rÃ©el.
try:
    from password_security import analyze_password
    from hash_audit import audit_algorithm, audit_hash
    from sentinel_osint import (
        valid_domain, get_subdomains, geolocate_hosts,
        detect_technologies, check_password_pwned,
        check_email_breaches
    )
    strength_probe = analyze_password("Sentinel-Integration-Only-2026!")
    algorithm_probe = audit_algorithm(
        "ARGON2ID",
        {"memory_kib": 19456, "time_cost": 2, "parallelism": 1}
    )
    hash_probe = audit_hash("5f4dcc3b5aa765d61d8327deb882cf99")
    assert isinstance(strength_probe, dict)
    assert isinstance(algorithm_probe, dict)
    assert isinstance(hash_probe, dict)
    assert valid_domain("example.com") is True
except Exception as exc:
    raise SystemExit(f"PrÃ©flight moteur Ã©chouÃ© : {type(exc).__name__}: {exc}")

app = app_path.read_text(encoding="utf-8")
schema = schema_path.read_text(encoding="utf-8")
html = html_path.read_text(encoding="utf-8")

required_routes = (
    "/api/password/analyze",
    "/api/password/hash-audit",
    "/api/password/audit-history",
    "/api/password/hash-format-audit",
    "/api/osint/scan",
    "/api/osint/history",
    "/api/breach/password",
    "/api/breach/email",
)
if any(route in app for route in required_routes):
    raise SystemExit("Une ou plusieurs routes cibles existent dÃ©jÃ  dans app.py. Aucun changement effectuÃ©.")
if 'from security_engine import analyze_url, risk_score, detect_event' not in app:
    raise SystemExit("Import security_engine exact introuvable. Aucun changement effectuÃ©.")
if "class URLCheck(BaseModel):" not in app:
    raise SystemExit("ModÃ¨le URLCheck introuvable. Aucun changement effectuÃ©.")
route_anchor = '@app.get("/api/scan-runs")'
if route_anchor not in app:
    raise SystemExit("Ancre de routes /api/scan-runs introuvable. Aucun changement effectuÃ©.")
if "</main>" not in html or "</script>" not in html:
    raise SystemExit("Ancres HTML </main> ou </script> introuvables. Aucun changement effectuÃ©.")
if 'id="sentinel-intel-modules"' in html:
    raise SystemExit("Le panneau Sentinel Intelligence existe dÃ©jÃ . Aucun changement effectuÃ©.")

# Imports : insertion basÃ©e sur la ligne rÃ©ellement prÃ©sente dans Expert.
imports = '''\nfrom password_security import analyze_password\nfrom hash_audit import audit_algorithm, audit_hash\nfrom sentinel_osint import (\n    valid_domain, get_subdomains, geolocate_hosts,\n    detect_technologies, check_password_pwned, check_email_breaches\n)\n'''
app_new = app.replace(
    'from security_engine import analyze_url, risk_score, detect_event',
    'from security_engine import analyze_url, risk_score, detect_event' + imports,
    1
)

models = '''\n\nclass PasswordStrengthRequest(BaseModel):\n    password: str = Field(min_length=1, max_length=1024)\n\n\nclass HashAlgorithmAuditRequest(BaseModel):\n    algorithm: str = Field(min_length=1, max_length=32)\n    parameters: dict[str, int] = Field(default_factory=dict)\n\n\nclass HashFormatAuditRequest(BaseModel):\n    hash_value: str = Field(min_length=1, max_length=4096)\n    declared_algorithm: Optional[str] = Field(default=None, max_length=32)\n\n\nclass PasswordBreachCheck(BaseModel):\n    password: str = Field(min_length=1, max_length=1024)\n\n\nclass EmailBreachCheck(BaseModel):\n    email: str = Field(min_length=3, max_length=254)\n\n\nclass OSINTScanRequest(BaseModel):\n    domain: str = Field(min_length=3, max_length=253)\n\n\n'''
app_new = app_new.replace("class URLCheck(BaseModel):", models + "class URLCheck(BaseModel):", 1)

routes = r'''\n\n# ---------------------------------------------------------------------\n# Password Security, Breach Intelligence et OSINT passif\n# ---------------------------------------------------------------------\n\ndef _sentinel_safe_password_result(result: dict) -> dict:\n    safe_keys = (\n        "score", "strength", "risk_level", "risk", "length",\n        "character_classes", "character_class_count", "entropy_bits",\n        "entropy_note", "findings", "recommendations", "algorithm",\n        "parameters", "confidence", "hash_required", "hash_stored",\n        "cracking_performed"\n    )\n    safe = {key: result[key] for key in safe_keys if key in result}\n    if "risk_level" not in safe and "risk" in safe:\n        safe["risk_level"] = safe["risk"]\n    return safe\n\n\ndef save_password_security_audit(audit_type: str, result: dict) -> int:\n    """Persist only non-secret findings; never persist a password or raw hash."""\n    safe = _sentinel_safe_password_result(result)\n    risk = safe.get("risk_level") or "IndÃ©terminÃ©"\n    details = dict(safe)\n    details["risk_level"] = risk\n    with conn() as c:\n        cursor = c.execute(\n            """\n            INSERT INTO password_security_audits\n            (audit_type, score, risk_level, algorithm, details_json, created_at)\n            VALUES (?, ?, ?, ?, ?, ?)\n            """,\n            (audit_type, safe.get("score"), risk, safe.get("algorithm"),\n             json.dumps(details, ensure_ascii=False), now())\n        )\n        return cursor.lastrowid\n\n\n@app.post("/api/password/analyze")\ndef password_strength_analyze(payload: PasswordStrengthRequest):\n    try:\n        result = _sentinel_safe_password_result(analyze_password(payload.password))\n        audit_id = save_password_security_audit("password_strength", result)\n        return {**result, "audit_id": audit_id, "password_stored": False}\n    except ValueError as exc:\n        raise HTTPException(status_code=400, detail=str(exc))\n\n\n@app.post("/api/password/hash-audit")\ndef password_hash_algorithm_audit(payload: HashAlgorithmAuditRequest):\n    try:\n        result = _sentinel_safe_password_result(audit_algorithm(payload.algorithm, payload.parameters))\n        audit_id = save_password_security_audit("hash_algorithm", result)\n        return {**result, "audit_id": audit_id}\n    except ValueError as exc:\n        raise HTTPException(status_code=400, detail=str(exc))\n\n\n@app.post("/api/password/hash-format-audit")\ndef password_hash_format_audit(payload: HashFormatAuditRequest):\n    """Identify an encoded hash in memory; the supplied hash is never persisted."""\n    try:\n        raw_result = audit_hash(payload.hash_value, payload.declared_algorithm)\n        result = _sentinel_safe_password_result(raw_result)\n        audit_id = save_password_security_audit("hash_format", result)\n        return {**result, "audit_id": audit_id, "hash_stored": False, "cracking_performed": False}\n    except ValueError as exc:\n        raise HTTPException(status_code=400, detail=str(exc))\n\n\n@app.get("/api/password/audit-history")\ndef password_security_audit_history(limit: int = 50):\n    limit = max(1, min(limit, 200))\n    with conn() as c:\n        rows = c.execute(\n            "SELECT id, audit_type, score, risk_level, algorithm, details_json, created_at "\n            "FROM password_security_audits ORDER BY id DESC LIMIT ?", (limit,)\n        ).fetchall()\n    items = []\n    for row in rows:\n        item = dict(row)\n        try:\n            item["details"] = json.loads(item.pop("details_json"))\n        except (TypeError, ValueError):\n            item["details"] = {}\n            item.pop("details_json", None)\n        items.append(item)\n    return {"count": len(items), "items": items}\n\n\ndef _sentinel_osint_authorized_public_domain(domain: str) -> list[str]:\n    """Require an explicit domain allowlist and resolve only public addresses."""\n    configured = os.getenv("SENTINEL_OSINT_ALLOWED_DOMAINS", "")\n    allowed = [x.strip().lower().rstrip(".") for x in configured.replace(";", ",").split(",") if x.strip()]\n    if not allowed:\n        raise HTTPException(status_code=503, detail="Configurez SENTINEL_OSINT_ALLOWED_DOMAINS avec vos domaines autorisÃ©s.")\n    if not any(domain == base or domain.endswith("." + base) for base in allowed):\n        raise HTTPException(status_code=403, detail="Ce domaine ne figure pas dans la liste OSINT autorisÃ©e.")\n    try:\n        records = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)\n    except OSError:\n        raise HTTPException(status_code=400, detail="Le domaine ne possÃ¨de pas de rÃ©solution DNS exploitable.")\n    addresses = set()\n    for record in records:\n        address = record[4][0].split("%")[0]\n        try:\n            ip = ipaddress.ip_address(address)\n            if ip.is_global:\n                addresses.add(str(ip))\n        except ValueError:\n            continue\n    if not addresses:\n        raise HTTPException(status_code=400, detail="Aucune adresse IP publique rÃ©solue pour ce domaine.")\n    return sorted(addresses)\n\n\n@app.post("/api/osint/scan")\ndef osint_scan(payload: OSINTScanRequest):\n    domain = payload.domain.strip().lower().rstrip(".")\n    if not valid_domain(domain):\n        raise HTTPException(status_code=400, detail="Nom de domaine invalide.")\n    resolved_ips = _sentinel_osint_authorized_public_domain(domain)\n    discovery_error = None\n    try:\n        subdomains = get_subdomains(domain)\n    except Exception:\n        subdomains = []\n        discovery_error = "Sources Certificate Transparency temporairement indisponibles."\n    try:\n        ip_locations = geolocate_hosts([domain, *subdomains])\n    except Exception:\n        ip_locations = {}\n    try:\n        technology_result = detect_technologies(domain)\n    except Exception:\n        technology_result = {"technologies": [], "security_headers": {}, "error": "Analyse technologique indisponible."}\n    headers = technology_result.get("security_headers", {})\n    result = {\n        "domain": domain,\n        "resolved_ips": resolved_ips,\n        "subdomains": subdomains,\n        "subdomain_count": len(subdomains),\n        "ip_locations": ip_locations,\n        "geolocation_notice": "La gÃ©olocalisation IP est approximative et ne garantit pas la position physique du serveur.",\n        "discovery_error": discovery_error,\n        "technologies": technology_result.get("technologies", []),\n        "security_headers": headers,\n        "missing_security_headers": [name for name, present in headers.items() if not present],\n        "http_status": technology_result.get("status_code"),\n        "technology_error": technology_result.get("error"),\n        "notice": "Reconnaissance passive sur domaine autorisÃ©. Les noms issus des certificats ne prouvent pas que les hÃ´tes sont actifs."\n    }\n    with conn() as c:\n        cursor = c.execute(\n            "INSERT INTO osint_scans(domain, result_json, created_at) VALUES (?, ?, ?)",\n            (domain, json.dumps(result, ensure_ascii=False), now())\n        )\n        result["scan_id"] = cursor.lastrowid\n    return result\n\n\n@app.get("/api/osint/history")\ndef osint_scan_history(limit: int = 30):\n    limit = max(1, min(limit, 100))\n    with conn() as c:\n        rows = c.execute(\n            "SELECT id, domain, result_json, created_at FROM osint_scans ORDER BY id DESC LIMIT ?",\n            (limit,)\n        ).fetchall()\n    items = []\n    for row in rows:\n        item = dict(row)\n        try:\n            item["result"] = json.loads(item.pop("result_json"))\n        except (TypeError, ValueError):\n            item["result"] = {}\n            item.pop("result_json", None)\n        items.append(item)\n    return {"count": len(items), "items": items}\n\n\n@app.post("/api/breach/password")\ndef password_breach_check(payload: PasswordBreachCheck):\n    """HIBP Pwned Passwords: k-anonymity SHA-1 range lookup; no persistence."""\n    try:\n        return check_password_pwned(payload.password)\n    except ValueError as exc:\n        raise HTTPException(status_code=400, detail=str(exc))\n    except Exception:\n        raise HTTPException(status_code=502, detail="Service de vÃ©rification des mots de passe indisponible.")\n\n\n@app.post("/api/breach/email")\ndef email_breach_check(payload: EmailBreachCheck):\n    """HIBP v3 email lookup; requires HIBP_API_KEY and is not persisted."""\n    try:\n        return check_email_breaches(payload.email)\n    except ValueError as exc:\n        raise HTTPException(status_code=400, detail=str(exc))\n    except RuntimeError as exc:\n        message = str(exc)\n        if "HIBP_API_KEY" in message:\n            raise HTTPException(status_code=503, detail=message)\n        raise HTTPException(status_code=502, detail=message)\n    except Exception:\n        raise HTTPException(status_code=502, detail="Service HIBP temporairement indisponible.")\n\n\n'''
# The raw route block above is intentionally stored with escaped newlines; decode it once.
routes = routes.replace("\\n", "\n")
app_new = app_new.replace(route_anchor, routes + route_anchor, 1)

schema_additions = '''\n\nCREATE TABLE IF NOT EXISTS password_security_audits (\n    id INTEGER PRIMARY KEY AUTOINCREMENT,\n    audit_type TEXT NOT NULL,\n    score INTEGER,\n    risk_level TEXT NOT NULL,\n    algorithm TEXT,\n    details_json TEXT NOT NULL,\n    created_at TEXT NOT NULL\n);\nCREATE INDEX IF NOT EXISTS idx_password_security_audits_created\nON password_security_audits(created_at);\n\nCREATE TABLE IF NOT EXISTS osint_scans (\n    id INTEGER PRIMARY KEY AUTOINCREMENT,\n    domain TEXT NOT NULL,\n    result_json TEXT NOT NULL,\n    created_at TEXT NOT NULL\n);\nCREATE INDEX IF NOT EXISTS idx_osint_scans_created\nON osint_scans(created_at);\n'''
schema_new = schema if "CREATE TABLE IF NOT EXISTS password_security_audits" in schema else schema.rstrip() + schema_additions

panel = r'''\n<section class="panel" id="sentinel-intel-modules" style="margin-top:16px">\n  <h3>Password Security &amp; OSINT Intelligence</h3>\n  <p class="muted">Audit cryptographique, vÃ©rification des compromissions et reconnaissance OSINT passive.</p>\n  <div class="panel" style="margin-top:12px">\n    <h4>Password Security Audit â€” robustesse</h4>\n    <div class="toolbar"><input id="ps-password" type="password" maxlength="1024" autocomplete="off" placeholder="Mot de passe Ã  analyser"><button onclick="sentinelAnalyzePassword()">Analyser la robustesse</button></div>\n    <div id="ps-strength-result" class="muted">Aucune analyse effectuÃ©e.</div>\n  </div>\n  <div class="panel" style="margin-top:12px">\n    <h4>Audit des paramÃ¨tres cryptographiques</h4>\n    <div class="toolbar"><select id="ps-algorithm"><option>ARGON2ID</option><option>ARGON2I</option><option>ARGON2D</option><option>BCRYPT</option><option>PBKDF2-SHA256</option><option>PBKDF2-SHA512</option><option>SCRYPT</option><option>MD5</option><option>SHA-1</option></select><textarea id="ps-parameters" rows="2" style="min-width:260px" placeholder="ParamÃ¨tres JSON">{"memory_kib":19456,"time_cost":2,"parallelism":1}</textarea><button onclick="sentinelAuditAlgorithm()">Auditer lâ€™algorithme</button></div>\n    <div id="ps-hash-result" class="muted">Aucun audit effectuÃ©.</div>\n  </div>\n  <div class="panel" style="margin-top:12px">\n    <h4>Identification du format dâ€™une empreinte</h4>\n    <div class="toolbar"><input id="ps-hash-value" type="password" maxlength="4096" autocomplete="off" placeholder="Empreinte Ã  identifier"><input id="ps-declared-algorithm" maxlength="32" placeholder="Algorithme dÃ©clarÃ© (facultatif)"><button onclick="sentinelAuditHashFormat()">Analyser lâ€™empreinte</button></div>\n    <div id="ps-format-result" class="muted">Lâ€™empreinte ne sera pas conservÃ©e.</div>\n  </div>\n  <div class="panel" style="margin-top:12px">\n    <h4>VÃ©rification des mots de passe compromis</h4>\n    <p class="muted">HIBP Pwned Passwords utilise une recherche par prÃ©fixe SHA-1. Le mot de passe en clair nâ€™est pas transmis ni enregistrÃ©.</p>\n    <div class="toolbar"><input id="ps-breach-password" type="password" maxlength="1024" autocomplete="off" placeholder="Mot de passe Ã  vÃ©rifier"><button onclick="sentinelCheckPasswordBreach()">VÃ©rifier les compromissions</button></div>\n    <div id="ps-breach-result" class="muted"></div>\n  </div>\n  <div class="panel" style="margin-top:12px">\n    <h4>VÃ©rification des adresses e-mail compromises</h4>\n    <p class="muted">Lâ€™adresse est transmise Ã  Have I Been Pwned. Une clÃ© HIBP_API_KEY est nÃ©cessaire sur le serveur.</p>\n    <div class="toolbar"><input id="ps-breach-email" type="email" maxlength="254" placeholder="Adresse e-mail"><button onclick="sentinelCheckEmailBreach()">VÃ©rifier lâ€™adresse</button></div>\n    <div id="ps-email-result" class="muted"></div>\n  </div>\n  <div class="panel" style="margin-top:12px">\n    <h4>OSINT Intelligence Scanner</h4>\n    <p class="muted">Reconnaissance passive : DNS, Certificate Transparency, IP publiques, technologies et en-tÃªtes HTTP. Le domaine doit Ãªtre explicitement autorisÃ© par le serveur.</p>\n    <div class="toolbar"><input id="osint-domain" type="text" maxlength="253" placeholder="Domaine autorisÃ©"><button onclick="sentinelRunOSINT()">Lancer le scan OSINT</button></div>\n    <div id="osint-result" class="muted">Aucun scan effectuÃ©.</div>\n  </div>\n  <div class="panel" style="margin-top:12px"><h4>Historique Password Security</h4><div id="ps-audit-history" class="muted">Chargement...</div></div>\n  <div class="panel" style="margin-top:12px"><h4>Historique OSINT</h4><div id="osint-history" class="muted">Chargement...</div></div>\n</section>\n'''
panel = panel.replace("\\n", "\n")

javascript = r'''\nfunction sentinelIntelColor(risk){\n  const v=String(risk||"").toLowerCase();\n  if(v.includes("critique"))return "#ef4444";\n  if(v.includes("Ã©levÃ©")||v.includes("eleve"))return "#f97316";\n  if(v.includes("modÃ©rÃ©")||v.includes("modere"))return "#eab308";\n  if(v.includes("faible"))return "#22c55e";\n  return "#94a3b8";\n}\nfunction sentinelIntelRender(id,data){\n  const target=$(id), risk=data.risk_level||data.risk||"IndÃ©terminÃ©", color=sentinelIntelColor(risk);\n  const findings=(data.findings||[]).map(x=>"<li>"+esc(x)+"</li>").join("");\n  const recs=(data.recommendations||[]).map(x=>"<li>"+esc(x)+"</li>").join("");\n  const score=data.score==null?"":"<p><b>Score :</b> "+esc(data.score)+"/100</p>";\n  const entropy=data.entropy_bits==null?"":"<p><b>Entropie thÃ©orique :</b> "+esc(data.entropy_bits)+" bits</p>";\n  const params=data.parameters?"<p><b>ParamÃ¨tres :</b> "+esc(JSON.stringify(data.parameters))+"</p>":"";\n  target.innerHTML="<div style='padding:10px;border-left:4px solid "+color+";background:#0f172a;border-radius:6px'><p><b>Risque :</b> <span style='color:"+color+"'>"+esc(risk)+"</span></p>"+score+entropy+params+"<p><b>Algorithme :</b> "+esc(data.algorithm||"â€”")+"</p>"+(findings?"<b>Constats</b><ul>"+findings+"</ul>":"<p>Aucun constat dÃ©favorable dÃ©tectÃ©.</p>")+(recs?"<b>Recommandations</b><ul>"+recs+"</ul>":"")+"<small>Audit : "+esc(data.audit_id??"â€”")+"</small></div>";\n}\nasync function sentinelAnalyzePassword(){\n  const input=$("ps-password"), target=$("ps-strength-result"), password=input.value;\n  if(!password){target.textContent="Saisis un mot de passe.";return;}\n  input.value="";target.textContent="Analyse en cours...";\n  try{const d=await api("/api/password/analyze",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password})});sentinelIntelRender("ps-strength-result",d);sentinelLoadPasswordHistory();}\n  catch(e){target.textContent="Erreur : "+e.message;}\n}\nasync function sentinelAuditAlgorithm(){\n  const target=$("ps-hash-result");\n  try{const parameters=JSON.parse($("ps-parameters").value||"{}");const d=await api("/api/password/hash-audit",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({algorithm:$("ps-algorithm").value,parameters})});sentinelIntelRender("ps-hash-result",d);sentinelLoadPasswordHistory();}\n  catch(e){target.textContent="Erreur : "+e.message;}\n}\nasync function sentinelAuditHashFormat(){\n  const input=$("ps-hash-value"),target=$("ps-format-result"),hash_value=input.value;\n  if(!hash_value){target.textContent="Saisis une empreinte.";return;}input.value="";target.textContent="Identification en cours...";\n  try{const d=await api("/api/password/hash-format-audit",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({hash_value,declared_algorithm:$("ps-declared-algorithm").value||null})});sentinelIntelRender("ps-format-result",d);sentinelLoadPasswordHistory();}\n  catch(e){target.textContent="Erreur : "+e.message;}\n}\nasync function sentinelCheckPasswordBreach(){\n  const input=$("ps-breach-password"),target=$("ps-breach-result"),password=input.value;if(!password){target.textContent="Saisis un mot de passe.";return;}input.value="";target.textContent="VÃ©rification HIBP en cours...";\n  try{const d=await api("/api/breach/password",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password})});target.textContent=d.pwned?"Mot de passe compromis : "+d.times_seen+" occurrence(s).":"Aucune occurrence trouvÃ©e dans Pwned Passwords.";}\n  catch(e){target.textContent="Erreur : "+e.message;}\n}\nasync function sentinelCheckEmailBreach(){\n  const input=$("ps-breach-email"),target=$("ps-email-result"),email=input.value.trim();if(!email){target.textContent="Saisis une adresse e-mail.";return;}input.value="";target.textContent="VÃ©rification HIBP en cours...";\n  try{const d=await api("/api/breach/email",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email})});const b=d.breaches||[];target.innerHTML=b.length?"<b>"+b.length+" compromission(s) trouvÃ©e(s).</b><pre>"+esc(JSON.stringify(b,null,2))+"</pre>":"Aucune compromission trouvÃ©e.";}\n  catch(e){target.textContent="Erreur : "+e.message;}\n}\nasync function sentinelRunOSINT(){\n  const domain=$("osint-domain").value.trim(),target=$("osint-result");if(!domain){target.textContent="Saisis un domaine autorisÃ©.";return;}target.textContent="Reconnaissance OSINT en cours...";\n  try{const d=await api("/api/osint/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({domain})});target.innerHTML="<p><b>Domaine :</b> "+esc(d.domain)+"</p><p><b>IP publiques :</b> "+esc((d.resolved_ips||[]).join(", "))+"</p><p><b>Sous-domaines :</b> "+esc(d.subdomain_count)+"</p><p><b>Technologies :</b> "+esc(JSON.stringify(d.technologies||[]))+"</p><p><b>En-tÃªtes manquants :</b> "+esc((d.missing_security_headers||[]).join(", "))+"</p><details><summary>RÃ©sultat dÃ©taillÃ©</summary><pre>"+esc(JSON.stringify(d,null,2))+"</pre></details>";sentinelLoadOSINTHistory();}\n  catch(e){target.textContent="Erreur OSINT : "+e.message;}\n}\nasync function sentinelLoadPasswordHistory(){\n  const target=$("ps-audit-history");try{const d=await api("/api/password/audit-history?limit=50");if(!d.items||!d.items.length){target.textContent="Aucun audit enregistrÃ©.";return;}target.innerHTML="<p><b>"+esc(d.count)+" audit(s) rÃ©cent(s)</b></p><div class='scroll'><table><thead><tr><th>Date</th><th>Type</th><th>Algorithme</th><th>Score</th><th>Risque</th></tr></thead><tbody>"+d.items.map(x=>"<tr><td>"+esc(x.created_at||"")+"</td><td>"+esc(x.audit_type||"")+"</td><td>"+esc(x.algorithm||"â€”")+"</td><td>"+(x.score==null?"â€”":esc(x.score+"/100"))+"</td><td>"+esc(x.risk_level||"")+"</td></tr>").join("")+"</tbody></table></div>";}catch(e){target.textContent="Historique indisponible : "+e.message;}\n}\nasync function sentinelLoadOSINTHistory(){\n  const target=$("osint-history");try{const d=await api("/api/osint/history?limit=30");if(!d.items||!d.items.length){target.textContent="Aucun scan OSINT enregistrÃ©.";return;}target.innerHTML="<div class='scroll'><table><thead><tr><th>Date</th><th>Domaine</th><th>Sous-domaines</th></tr></thead><tbody>"+d.items.map(x=>"<tr><td>"+esc(x.created_at||"")+"</td><td>"+esc(x.domain||"")+"</td><td>"+esc(x.result?.subdomain_count??0)+"</td></tr>").join("")+"</tbody></table></div>";}catch(e){target.textContent="Historique OSINT indisponible : "+e.message;}\n}\nsentinelLoadPasswordHistory();sentinelLoadOSINTHistory();\n'''
javascript = javascript.replace("\\n", "\n")

html_new = html.replace("</main>", panel + "\n</main>", 1)
html_new = html_new.rsplit("</script>", 1)[0] + javascript + "\n</script>" + html.rsplit("</script>", 1)[1]

schema_additions = '''\n\nCREATE TABLE IF NOT EXISTS password_security_audits (\n    id INTEGER PRIMARY KEY AUTOINCREMENT,\n    audit_type TEXT NOT NULL,\n    score INTEGER,\n    risk_level TEXT NOT NULL,\n    algorithm TEXT,\n    details_json TEXT NOT NULL,\n    created_at TEXT NOT NULL\n);\nCREATE INDEX IF NOT EXISTS idx_password_security_audits_created\nON password_security_audits(created_at);\n\nCREATE TABLE IF NOT EXISTS osint_scans (\n    id INTEGER PRIMARY KEY AUTOINCREMENT,\n    domain TEXT NOT NULL,\n    result_json TEXT NOT NULL,\n    created_at TEXT NOT NULL\n);\nCREATE INDEX IF NOT EXISTS idx_osint_scans_created\nON osint_scans(created_at);\n'''
schema_new = schema if "CREATE TABLE IF NOT EXISTS password_security_audits" in schema else schema.rstrip() + schema_additions

# Validate Python before touching any project file.
compile(app_new, str(app_path), "exec")

stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
backup = root / "backups" / f"security-integration-{stamp}"
backup.mkdir(parents=True, exist_ok=True)
paths = [app_path, schema_path, html_path, requirements_path]
for path in paths:
    if path.exists():
        shutil.copy2(path, backup / path.name)

db_path = Path(os.environ.get("SENTINEL_DB", str(backend / "sentinel.db")))
if db_path.exists():
    src = sqlite3.connect(str(db_path))
    dst = sqlite3.connect(str(backup / "sentinel.db"))
    src.backup(dst)
    dst.close()
    src.close()

try:
    app_path.write_text(app_new, encoding="utf-8")
    schema_path.write_text(schema_new, encoding="utf-8")
    html_path.write_text(html_new, encoding="utf-8")
    if requirements_path.exists():
        req = requirements_path.read_text(encoding="utf-8")
        if "certifi" not in req.lower():
            requirements_path.write_text(req.rstrip() + "\ncertifi>=2024.2.2\n", encoding="utf-8")
    with sqlite3.connect(str(db_path)) as db:
        db.executescript(schema_additions)
        names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"password_security_audits", "osint_scans"}.issubset(names):
            raise RuntimeError("Migration SQLite incomplÃ¨te.")
    compile(app_path.read_text(encoding="utf-8"), str(app_path), "exec")
except Exception:
    for path in paths:
        saved = backup / path.name
        if saved.exists():
            shutil.copy2(saved, path)
    raise

print("INTEGRATION FICHIERS ET MIGRATION : OK")
print("Sauvegarde :", backup)
print("Base SQLite :", db_path)
print("Routes ajoutÃ©es :", ", ".join(required_routes))
print("Interface Password Security / OSINT ajoutÃ©e.")
print("Aucun mot de passe ou hash brut n'est enregistrÃ© dans l'historique.")
print("OSINT exige SENTINEL_OSINT_ALLOWED_DOMAINS.")
print("Email breach exige HIBP_API_KEY.")
print("Le serveur en cours n'a pas Ã©tÃ© redÃ©marrÃ©.")