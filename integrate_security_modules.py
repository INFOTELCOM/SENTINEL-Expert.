from pathlib import Path
from datetime import datetime
import os, shutil, sqlite3, py_compile

root = Path.home() / "Projects" / "SENTINEL-GITHUB-INTEGRATION" / "expert-v0.2.0"
backend = root / "backend"
frontend = root / "frontend"

app_path = backend / "app.py"
schema_path = backend / "schema.sql"
html_path = frontend / "index.html"
requirements_path = backend / "requirements.txt"
db_path = Path(os.environ.get("SENTINEL_DB", str(backend / "sentinel.db")))

for p in [
    app_path, schema_path, html_path,
    backend / "password_security.py",
    backend / "hash_audit.py",
    backend / "sentinel_osint.py"
]:
    if not p.exists():
        raise SystemExit(f"Fichier nécessaire introuvable : {p}")

app = app_path.read_text(encoding="utf-8")
schema = schema_path.read_text(encoding="utf-8")
html = html_path.read_text(encoding="utf-8")

routes_to_check = [
    "/api/password/analyze",
    "/api/password/hash-audit",
    "/api/password/audit-history",
    "/api/password/hash-format-audit",
    "/api/osint/scan",
    "/api/osint/history",
    "/api/breach/password",
    "/api/breach/email",
]

if any(route in app for route in routes_to_check):
    raise SystemExit("Certaines routes sont déjà présentes. Intégration annulée pour éviter les doublons.")

if 'from cve_correlator import correlate_asset' not in app:
    raise SystemExit("Point d'insertion des imports introuvable.")

if "class URLCheck(BaseModel):" not in app:
    raise SystemExit("Point d'insertion des modèles introuvable.")

route_anchor = '@app.get("/api/cve/assets/{asset_id}/correlate")'
if route_anchor not in app:
    route_anchor = '@app.get("/api/scan-runs")'

if route_anchor not in app:
    raise SystemExit("Point d'insertion des routes introuvable.")

if "</main>" not in html or "</script>" not in html:
    raise SystemExit("Points d'insertion frontend introuvables.")

if 'id="sentinel-intel-modules"' in html:
    raise SystemExit("Le panneau existe déjà. Intégration annulée.")

for name in ["def conn():", "def now():"]:
    if name not in app:
        raise SystemExit(f"Fonction backend manquante : {name}")

# Préparation du nouveau backend
imports = """
from password_security import analyze_password
from hash_audit import audit_algorithm, audit_hash
from sentinel_osint import (
    valid_domain, get_subdomains, geolocate_hosts,
    detect_technologies, check_password_pwned,
    check_email_breaches
)
"""
app_new = app.replace(
    "from cve_correlator import correlate_asset",
    "from cve_correlator import correlate_asset\n" + imports,
    1
)

models = r'''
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


'''
app_new = app_new.replace(
    "class URLCheck(BaseModel):",
    models + "class URLCheck(BaseModel):",
    1
)

routes = r'''
def save_password_security_audit(audit_type: str, result: dict) -> int:
    """Save non-secret metadata only. Never persist a password or raw hash."""
    risk = result.get("risk_level") or result.get("risk") or "Indéterminé"
    algorithm = result.get("algorithm")

    safe_keys = (
        "score", "strength", "risk_level", "length",
        "character_classes", "character_class_count",
        "entropy_bits", "entropy_note", "findings",
        "recommendations", "algorithm", "parameters",
        "confidence", "hash_required", "hash_stored",
        "cracking_performed"
    )
    safe_details = {key: result[key] for key in safe_keys if key in result}
    safe_details["risk_level"] = risk

    with conn() as c:
        cursor = c.execute(
            """
            INSERT INTO password_security_audits
            (audit_type, score, risk_level, algorithm, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                audit_type, result.get("score"), risk, algorithm,
                json.dumps(safe_details, ensure_ascii=False), now()
            )
        )
        return cursor.lastrowid


@app.post("/api/password/analyze")
def password_strength_analyze(payload: PasswordStrengthRequest):
    """Analyze in memory; persist only non-secret findings."""
    try:
        result = analyze_password(payload.password)
        audit_id = save_password_security_audit("password_strength", result)
        return {**result, "audit_id": audit_id}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/password/hash-audit")
def password_hash_algorithm_audit(payload: HashAlgorithmAuditRequest):
    try:
        result = audit_algorithm(payload.algorithm, payload.parameters)
        audit_id = save_password_security_audit("hash_algorithm", result)
        return {**result, "audit_id": audit_id}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/password/hash-format-audit")
def password_hash_format_audit(payload: HashFormatAuditRequest):
    """Identify a supplied hash format without storing the hash."""
    try:
        result = audit_hash(payload.hash_value, payload.declared_algorithm)
        result.setdefault("risk_level", result.get("risk", "À examiner"))
        audit_id = save_password_security_audit("hash_format", result)
        return {**result, "audit_id": audit_id}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/password/audit-history")
def password_security_audit_history(limit: int = 50):
    limit = max(1, min(limit, 200))
    with conn() as c:
        rows = c.execute(
            """
            SELECT id, audit_type, score, risk_level,
                   algorithm, details_json, created_at
            FROM password_security_audits
            ORDER BY id DESC LIMIT ?
            """,
            (limit,)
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


def _sentinel_check_osint_scope(domain: str):
    """Require an administrator-configured allowlist and public DNS."""
    allowed = [
        item.strip().lower().rstrip(".")
        for item in os.getenv("SENTINEL_OSINT_ALLOWED_DOMAINS", "").replace(";", ",").split(",")
        if item.strip()
    ]
    if not allowed:
        raise HTTPException(
            status_code=503,
            detail="Configurez SENTINEL_OSINT_ALLOWED_DOMAINS avec vos domaines autorisés."
        )

    if not any(domain == base or domain.endswith("." + base) for base in allowed):
        raise HTTPException(
            status_code=403,
            detail="Ce domaine ne figure pas dans la liste des domaines OSINT autorisés."
        )

    try:
        records = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except OSError:
        raise HTTPException(status_code=400, detail="Le domaine ne possède pas de résolution DNS exploitable.")

    addresses = set()
    for record in records:
        address = record[4][0].split("%")[0]
        try:
            if ipaddress.ip_address(address).is_global:
                addresses.add(address)
        except ValueError:
            continue

    if not addresses:
        raise HTTPException(status_code=400, detail="Aucune adresse IP publique valide pour ce domaine.")

    return sorted(addresses)


@app.post("/api/osint/scan")
def osint_scan(payload: OSINTScanRequest):
    domain = payload.domain.strip().lower().rstrip(".")

    if not valid_domain(domain):
        raise HTTPException(status_code=400, detail="Nom de domaine invalide.")

    resolved_ips = _sentinel_check_osint_scope(domain)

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
        technology_result = {"technologies": [], "security_headers": {}, "error": "Analyse technique indisponible."}

    headers = technology_result.get("security_headers", {})
    missing_headers = [name for name, present in headers.items() if not present]

    result = {
        "domain": domain,
        "resolved_ips": resolved_ips,
        "subdomains": subdomains,
        "subdomain_count": len(subdomains),
        "ip_locations": ip_locations,
        "geolocation_notice": "La géolocalisation IP est approximative.",
        "discovery_error": discovery_error,
        "technologies": technology_result.get("technologies", []),
        "security_headers": headers,
        "missing_security_headers": missing_headers,
        "http_status": technology_result.get("status_code"),
        "technology_error": technology_result.get("error"),
        "notice": "Reconnaissance passive. Les noms issus des certificats ne prouvent pas que les hôtes sont actifs."
    }

    with conn() as c:
        cursor = c.execute(
            "INSERT INTO osint_scans(domain, result_json, created_at) VALUES(?,?,?)",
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
    """HIBP Pwned Passwords uses a SHA-1 prefix lookup; no plaintext is stored."""
    try:
        return check_password_pwned(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=502, detail="Service de vérification des mots de passe indisponible.")


@app.post("/api/breach/email")
def email_breach_check(payload: EmailBreachCheck):
    """Email address is sent to HIBP; the result is not persisted."""
    try:
        return check_email_breaches(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        message = str(exc)
        if "HIBP_API_KEY" in message:
            raise HTTPException(status_code=503, detail=message)
        raise HTTPException(status_code=502, detail=message)
    except Exception:
        raise HTTPException(status_code=502, detail="Service HIBP temporairement indisponible.")


'''

app_new = app_new.replace(route_anchor, routes + "\n" + route_anchor, 1)

schema_additions = r'''
CREATE TABLE IF NOT EXISTS password_security_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_type TEXT NOT NULL,
    score INTEGER,
    risk_level TEXT NOT NULL,
    algorithm TEXT,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_password_security_audits_created
ON password_security_audits(created_at);

CREATE TABLE IF NOT EXISTS osint_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_osint_scans_created
ON osint_scans(created_at);
'''

schema_new = schema.rstrip() + "\n\n" + schema_additions + "\n"

panel = r'''
<section class="panel" id="sentinel-intel-modules" style="margin-top:16px">
  <h3>Password Security & OSINT Intelligence</h3>
  <p class="muted">Audit cryptographique, vérification des compromissions et reconnaissance OSINT passive.</p>

  <div class="panel" style="margin-top:12px">
    <h4>Password Security Audit — robustesse</h4>
    <div class="toolbar">
      <input id="ps-password" type="password" maxlength="1024" autocomplete="off"
             placeholder="Mot de passe à analyser">
      <button onclick="sentinelAnalyzePassword()">Analyser la robustesse</button>
    </div>
    <div id="ps-strength-result" class="muted">Aucune analyse effectuée.</div>
  </div>

  <div class="panel" style="margin-top:12px">
    <h4>Audit des paramètres cryptographiques</h4>
    <div class="toolbar">
      <select id="ps-algorithm">
        <option>ARGON2ID</option>
        <option>ARGON2I</option>
        <option>ARGON2D</option>
        <option>BCRYPT</option>
        <option>PBKDF2-SHA256</option>
        <option>PBKDF2-SHA512</option>
        <option>SCRYPT</option>
        <option>MD5</option>
        <option>SHA-1</option>
      </select>
      <textarea id="ps-parameters" rows="2" style="min-width:260px"
        placeholder="Paramètres JSON">{"memory_kib":19456,"time_cost":2,"parallelism":1}</textarea>
      <button onclick="sentinelAuditAlgorithm()">Auditer l'algorithme</button>
    </div>
    <div id="ps-hash-result" class="muted">Aucun audit effectué.</div>
  </div>

  <div class="panel" style="margin-top:12px">
    <h4>Identification du format d'une empreinte</h4>
    <div class="toolbar">
      <input id="ps-hash-value" type="password" maxlength="4096" autocomplete="off"
        placeholder="Empreinte à identifier">
      <input id="ps-declared-algorithm" maxlength="32" placeholder="Algorithme déclaré (facultatif)">
      <button onclick="sentinelAuditHashFormat()">Analyser l'empreinte</button>
    </div>
    <div id="ps-format-result" class="muted">L'empreinte ne sera pas conservée.</div>
  </div>

  <div class="panel" style="margin-top:12px">
    <h4>Vérification des mots de passe compromis</h4>
    <p class="muted">Vérification HIBP Pwned Passwords par préfixe SHA-1. Le mot de passe en clair n'est pas transmis ni enregistré.</p>
    <div class="toolbar">
      <input id="ps-breach-password" type="password" maxlength="1024" autocomplete="off"
        placeholder="Mot de passe à vérifier">
      <button onclick="sentinelCheckPasswordBreach()">Vérifier les compromissions</button>
    </div>
    <div id="ps-breach-result" class="muted"></div>
  </div>

  <div class="panel" style="margin-top:12px">
    <h4>Vérification des adresses e-mail compromises</h4>
    <p class="muted">L'adresse est transmise à Have I Been Pwned. Une clé HIBP_API_KEY est nécessaire sur le serveur.</p>
    <div class="toolbar">
      <input id="ps-breach-email" type="email" maxlength="254" placeholder="Adresse e-mail">
      <button onclick="sentinelCheckEmailBreach()">Vérifier l'adresse</button>
    </div>
    <div id="ps-email-result" class="muted"></div>
  </div>

  <div class="panel" style="margin-top:12px">
    <h4>OSINT Intelligence Scanner</h4>
    <p class="muted">Reconnaissance passive : Certificate Transparency, DNS, IP publiques, technologies et en-têtes HTTP. Le domaine doit figurer dans la liste d'autorisation du serveur.</p>
    <div class="toolbar">
      <input id="osint-domain" type="text" maxlength="253" placeholder="Domaine autorisé, ex. example.com">
      <button onclick="sentinelRunOSINT()">Lancer le scan OSINT</button>
    </div>
    <div id="osint-result" class="muted">Aucun scan effectué.</div>
  </div>

  <div class="panel" style="margin-top:12px">
    <h4>Historique Password Security</h4>
    <div id="ps-audit-history" class="muted">Chargement...</div>
  </div>

  <div class="panel" style="margin-top:12px">
    <h4>Historique OSINT</h4>
    <div id="osint-history" class="muted">Chargement...</div>
  </div>
</section>
'''

javascript = r'''
function sentinelIntelColor(risk){
  const value=String(risk||"").toLowerCase();
  if(value.includes("critique")) return "#ef4444";
  if(value.includes("élevé") || value.includes("eleve")) return "#f97316";
  if(value.includes("modéré") || value.includes("modere")) return "#eab308";
  if(value.includes("faible")) return "#22c55e";
  return "#94a3b8";
}

function sentinelIntelRender(targetId,data){
  const target=$(targetId);
  const color=sentinelIntelColor(data.risk_level || data.risk);
  const findings=(data.findings||[]).map(x=>"<li>"+esc(x)+"</li>").join("");
  const recommendations=(data.recommendations||[]).map(x=>"<li>"+esc(x)+"</li>").join("");
  const score=data.score==null?"":"<p><b>Score :</b> "+esc(data.score)+"/100</p>";
  const entropy=data.entropy_bits==null?"":"<p><b>Entropie théorique :</b> "+esc(data.entropy_bits)+" bits</p>";
  const params=data.parameters?"<p><b>Paramètres :</b> "+esc(JSON.stringify(data.parameters))+"</p>":"";
  target.innerHTML=
    "<div style='padding:10px;border-left:4px solid "+color+";background:#0f172a;border-radius:6px'>"+
    "<p><b>Risque :</b> <span style='color:"+color+"'>"+esc(data.risk_level||data.risk||"Indéterminé")+"</span></p>"+
    score+entropy+params+
    "<p><b>Algorithme :</b> "+esc(data.algorithm||"—")+"</p>"+
    (findings?"<b>Constats</b><ul>"+findings+"</ul>":"<p>Aucun constat défavorable détecté.</p>")+
    (recommendations?"<b>Recommandations</b><ul>"+recommendations+"</ul>":"")+
    "<small>Audit : "+esc(data.audit_id??"—")+"</small></div>";
}

async function sentinelAnalyzePassword(){
  const input=$("ps-password"), target=$("ps-strength-result");
  const password=input.value;
  if(!password){target.textContent="Saisis un mot de passe.";return;}
  input.value="";
  target.textContent="Analyse en cours...";
  try{
    const data=await api("/api/password/analyze",{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({password})
    });
    sentinelIntelRender("ps-strength-result",data);
  }catch(e){target.textContent="Erreur : "+e.message;}
}

async function sentinelAuditAlgorithm(){
  const target=$("ps-hash-result");
  try{
    const parameters=JSON.parse($("ps-parameters").value||"{}");
    const data=await api("/api/password/hash-audit",{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({algorithm:$("ps-algorithm").value,parameters})
    });
    sentinelIntelRender("ps-hash-result",data);
    sentinelLoadPasswordHistory();
  }catch(e){target.textContent="Erreur : "+e.message;}
}

async function sentinelAuditHashFormat(){
  const input=$("ps-hash-value"), target=$("ps-format-result");
  const hash_value=input.value;
  if(!hash_value){target.textContent="Saisis une empreinte.";return;}
  input.value="";
  target.textContent="Identification en cours...";
  try{
    const data=await api("/api/password/hash-format-audit",{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({
        hash_value,
        declared_algorithm:$("ps-declared-algorithm").value||null
      })
    });
    sentinelIntelRender("ps-format-result",data);
    sentinelLoadPasswordHistory();
  }catch(e){target.textContent="Erreur : "+e.message;}
}

async function sentinelCheckPasswordBreach(){
  const input=$("ps-breach-password"), target=$("ps-breach-result");
  const password=input.value;
  if(!password){target.textContent="Saisis un mot de passe.";return;}
  input.value="";
  target.textContent="Vérification HIBP en cours...";
  try{
    const data=await api("/api/breach/password",{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({password})
    });
    target.innerHTML=data.pwned
      ? "<b style='color:#ef4444'>Mot de passe compromis</b> — "+esc(data.times_seen)+" occurrence(s)."
      : "<b style='color:#22c55e'>Aucune occurrence trouvée dans Pwned Passwords.</b>";
  }catch(e){target.textContent="Erreur : "+e.message;}
}

async function sentinelCheckEmailBreach(){
  const input=$("ps-breach-email"), target=$("ps-email-result");
  const email=input.value.trim();
  if(!email){target.textContent="Saisis une adresse e-mail.";return;}
  input.value="";
  target.textContent="Vérification HIBP en cours...";
  try{
    const data=await api("/api/breach/email",{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({email})
    });
    const breaches=data.breaches||[];
    target.innerHTML=breaches.length
      ? "<b style='color:#ef4444'>"+breaches.length+" compromission(s) trouvée(s).</b><pre>"+esc(JSON.stringify(breaches,null,2))+"</pre>"
      : "<b style='color:#22c55e'>Aucune compromission trouvée.</b>";
  }catch(e){target.textContent="Erreur : "+e.message;}
}

async function sentinelRunOSINT(){
  const domain=$("osint-domain").value.trim();
  const target=$("osint-result");
  if(!domain){target.textContent="Saisis un domaine autorisé.";return;}
  target.textContent="Reconnaissance OSINT en cours...";
  try{
    const data=await api("/api/osint/scan",{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({domain})
    });
    target.innerHTML=
      "<p><b>Domaine :</b> "+esc(data.domain)+"</p>"+
      "<p><b>IP publiques :</b> "+esc((data.resolved_ips||[]).join(", "))+"</p>"+
      "<p><b>Sous-domaines :</b> "+esc(data.subdomain_count)+"</p>"+
      "<p><b>Technologies :</b> "+esc(JSON.stringify(data.technologies||[]))+"</p>"+
      "<p><b>En-têtes manquants :</b> "+esc((data.missing_security_headers||[]).join(", "))+"</p>"+
      "<details><summary>Résultat détaillé</summary><pre>"+esc(JSON.stringify(data,null,2))+"</pre></details>";
    sentinelLoadOSINTHistory();
  }catch(e){target.textContent="Erreur OSINT : "+e.message;}
}

async function sentinelLoadPasswordHistory(){
  const target=$("ps-audit-history");
  try{
    const data=await api("/api/password/audit-history?limit=50");
    if(!data.items||!data.items.length){
      target.textContent="Aucun audit enregistré.";
      return;
    }
    target.innerHTML="<p><b>"+esc(data.count)+" audit(s) récent(s)</b></p>"+
      "<div class='scroll'><table><thead><tr><th>Date</th><th>Type</th><th>Algorithme</th><th>Score</th><th>Risque</th></tr></thead><tbody>"+
      data.items.map(item=>
        "<tr><td>"+esc(item.created_at||"")+"</td>"+
        "<td>"+esc(item.audit_type||"")+"</td>"+
        "<td>"+esc(item.algorithm||"—")+"</td>"+
        "<td>"+(item.score==null?"—":esc(item.score+"/100"))+"</td>"+
        "<td>"+esc(item.risk_level||"")+"</td></tr>"
      ).join("")+"</tbody></table></div>";
  }catch(e){target.textContent="Historique indisponible : "+e.message;}
}

async function sentinelLoadOSINTHistory(){
  const target=$("osint-history");
  try{
    const data=await api("/api/osint/history?limit=30");
    if(!data.items||!data.items.length){
      target.textContent="Aucun scan OSINT enregistré.";
      return;
    }
    target.innerHTML="<div class='scroll'><table><thead><tr><th>Date</th><th>Domaine</th><th>Sous-domaines</th></tr></thead><tbody>"+
      data.items.map(item=>
        "<tr><td>"+esc(item.created_at||"")+"</td>"+
        "<td>"+esc(item.domain||"")+"</td>"+
        "<td>"+esc(item.result?.subdomain_count??0)+"</td></tr>"
      ).join("")+"</tbody></table></div>";
  }catch(e){target.textContent="Historique OSINT indisponible : "+e.message;}
}

sentinelLoadPasswordHistory();
sentinelLoadOSINTHistory();
'''

html_new = html.replace("</main>", panel + "\n</main>", 1)
html_new = html_new.replace("</script>", javascript + "\n</script>", 1)

# Schéma complémentaire
schema_additions = r'''
CREATE TABLE IF NOT EXISTS password_security_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_type TEXT NOT NULL,
    score INTEGER,
    risk_level TEXT NOT NULL,
    algorithm TEXT,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_password_security_audits_created
ON password_security_audits(created_at);

CREATE TABLE IF NOT EXISTS osint_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_osint_scans_created
ON osint_scans(created_at);
'''

schema_new = schema.rstrip() + "\n\n" + schema_additions + "\n"

# Vérification syntaxique avant modification
compile(app_new, str(app_path), "exec")

# Sauvegardes
stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
backup = root / "backups" / f"security-integration-{stamp}"
backup.mkdir(parents=True, exist_ok=True)

for path in [app_path, schema_path, html_path, requirements_path]:
    if path.exists():
        shutil.copy2(path, backup / path.name)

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
        requirements = requirements_path.read_text(encoding="utf-8")
        if "certifi" not in requirements.lower():
            requirements_path.write_text(
                requirements.rstrip() + "\ncertifi>=2024.2.2\n",
                encoding="utf-8"
            )

    # Migration immédiate, additive et non destructive
    with sqlite3.connect(str(db_path)) as db:
        db.executescript(schema_additions)
        tables = {
            row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert "password_security_audits" in tables
        assert "osint_scans" in tables

    compile(app_path.read_text(encoding="utf-8"), str(app_path), "exec")

except Exception:
    for path in [app_path, schema_path, html_path, requirements_path]:
        saved = backup / path.name
        if saved.exists():
            shutil.copy2(saved, path)
    raise

print("\nINTEGRATION PREPAREE AVEC SUCCES")
print("Sauvegardes :", backup)
print("Backend :", app_path)
print("Frontend :", html_path)
print("Base SQLite :", db_path)
print("Tables ajoutées : password_security_audits, osint_scans")
print("API Password Security : 3 routes + audit de format")
print("API Breach Intelligence : 2 routes")
print("API OSINT : scan + historique")
print("Syntaxe Python : valide")
print("Le serveur existant n'a pas été redémarré.")