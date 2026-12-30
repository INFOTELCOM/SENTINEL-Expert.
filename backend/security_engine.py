"""Defensive, explainable URL triage and risk helpers for SENTINEL.
No URL is fetched or submitted to a third party by the local analyzer.
"""
from urllib.parse import urlsplit, unquote, parse_qs, urlunsplit
import ipaddress, re, socket, difflib
import os
SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","cutt.ly","rebrand.ly","shorturl.at","rb.gy"}
SUSPICIOUS_TLDS = {"zip","mov","click","country","kim","work","top","gq","tk","ml","cf","ga","buzz","rest"}
BRANDS = {"microsoft": ["microsoft.com","live.com","office.com"], "google":["google.com","gmail.com","googleapis.com"], "apple":["apple.com","icloud.com"], "paypal":["paypal.com"], "amazon":["amazon.com","amazon.fr"], "facebook":["facebook.com","meta.com"], "netflix":["netflix.com"], "docusign":["docusign.com"]}
BAD_EXT = {"exe","scr","js","jse","vbs","vbe","hta","bat","cmd","ps1","msi","dll","iso","img","lnk","jar","apk","docm","xlsm"}



def _normalize_reputation_url(raw_url):
    """Normalise une URL sans supprimer son chemin ni ses parametres."""
    try:
        p = urlsplit((raw_url or "").strip())
        scheme = p.scheme.lower()
        host = p.hostname

        if scheme not in ("http", "https") or not host:
            return ""

        host = host.encode("idna").decode("ascii").lower()
        port = p.port

        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"

        netloc = host
        if port is not None and not (
            (scheme == "http" and port == 80) or
            (scheme == "https" and port == 443)
        ):
            netloc += ":" + str(port)

        path = p.path or "/"
        return urlunsplit((scheme, netloc, path, p.query, ""))

    except (ValueError, UnicodeError):
        return ""


def _load_local_bad_urls():
    """Charge les URL exactes presentes dans le flux local."""
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "data",
        "phishing_urls.txt"
    )
    urls = set()

    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            for line in handle:
                item = line.strip()
                if not item or item.startswith("#"):
                    continue

                normalized = _normalize_reputation_url(item)
                if normalized:
                    urls.add(normalized)

        return urls, "locale_consultee" if urls else "locale_vide"

    except OSError:
        return set(), "indisponible"


def analyze_url(raw: str) -> dict:
    """Analyse statique locale d'une URL. Aucun accès réseau ni soumission externe."""
    original = (raw or "").strip()
    reasons = []
    indicators = []
    score = 0
    local_bad_urls, reputation_status = _load_local_bad_urls()

    if not original:
        return {
            "url": original,
            "normalized_url": "",
            "verdict": "inconnu",
            "score": 0,
            "confidence": "faible",
            "reasons": ["URL vide"],
            "indicators": [],
            "analysis_mode": "local-heuristics",
            "external_submission": False,
            "reputation_status": reputation_status,
            "disclaimer": "Analyse statique locale uniquement. La réputation et la destination réelle ne sont pas vérifiées."
        }

    candidate = original if re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*:", original
    ) else "https://" + original

    def add(points, reason, indicator=None):
        nonlocal score
        score += points
        reasons.append(reason)
        if indicator and indicator not in indicators:
            indicators.append(indicator)

    try:
        if len(original) > 4096:
            add(15, "URL exceptionnellement longue", "long-url")

        p = urlsplit(candidate)
        scheme = p.scheme.lower()
        host = (p.hostname or "").rstrip(".").lower()

        if scheme not in ("http", "https"):
            add(40, "Schéma non web ou potentiellement dangereux", "dangerous-scheme")

        if p.username is not None or p.password is not None:
            add(30, "Identifiants intégrés dans l'URL : risque de tromperie", "userinfo")

        if not host:
            raise ValueError("Nom d'hôte absent")

        if len(host) > 60:
            add(8, "Nom d'hôte particulièrement long", "long-host")

        if host.count("-") >= 3:
            add(8, "Nom d'hôte comportant de nombreux tirets", "many-hyphens")

        if len(host.split(".")) >= 5:
            add(8, "Nombre élevé de sous-domaines", "many-subdomains")

        try:
            ipaddress.ip_address(host)
            add(20, "Hôte sous forme d'adresse IP littérale", "ip-literal")
        except ValueError:
            pass

        try:
            ascii_host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            ascii_host = host
            add(25, "Nom de domaine Unicode impossible à normaliser", "invalid-idn")

        if any(ord(char) > 127 for char in host):
            add(18, "Nom de domaine contenant des caractères Unicode : vérifier les caractères ressemblants", "unicode-idn")

        if "xn--" in ascii_host:
            add(18, "Nom de domaine contenant une représentation Punycode", "punycode")

        normalized_candidate = _normalize_reputation_url(candidate)
        matched_url = (
            normalized_candidate
            if normalized_candidate in local_bad_urls
            else None
        )

        if matched_url:
            add(
                75,
                "URL exacte presente dans le flux local PhishTank",
                "local-reputation-match"
            )

        tld = ascii_host.rsplit(".", 1)[-1] if "." in ascii_host else ""
        if tld in SUSPICIOUS_TLDS:
            add(10, f"Extension de domaine à surveiller : {tld}", "suspicious-tld")

        if ascii_host in SHORTENERS:
            add(18, "Raccourcisseur d'URL : destination finale non vérifiée", "shortener")

        labels = ascii_host.split(".")
        official = False

        for domains in BRANDS.values():
            if any(
                ascii_host == domain or ascii_host.endswith("." + domain)
                for domain in domains
            ):
                official = True
                break

        if not official:
            for brand in BRANDS:
                found = False
                for label in labels[:-1]:
                    parts = [part for part in label.split("-") if part]
                    candidates = parts + [label]
                    for part in candidates:
                        ratio = difflib.SequenceMatcher(
                            None, part, brand
                        ).ratio()
                        if part == brand or (
                            len(part) >= 4 and ratio >= 0.82
                        ):
                            add(
                                30,
                                f"Domaine ressemblant à la marque {brand} : usurpation possible",
                                "brand-impersonation"
                            )
                            found = True
                            break
                    if found:
                        break
                if found:
                    break

        if scheme == "http":
            add(5, "Connexion HTTP non chiffrée", "http")

        try:
            port = p.port
            if port is not None and port not in (80, 443):
                add(8, f"Port web non standard : {port}", "nonstandard-port")
        except ValueError:
            add(15, "Numéro de port invalide", "invalid-port")

        decoded = unquote(p.path + "?" + p.query).lower()

        if re.search(r"%[0-9a-f]{2}", p.path.lower()):
            add(5, "Chemin contenant des caractères encodés", "encoded-path")

        if any(term in decoded for term in (
            "phishing", "credential", "password-reset",
            "account-verification", "steal-password"
        )):
            add(25, "Indicateur explicite de phishing ou de collecte d'identifiants", "phishing-keyword")

        if any(term in decoded for term in (
            "login", "signin", "verify", "password",
            "wallet", "account", "auth"
        )):
            add(6, "Chemin ou paramètres évoquant une authentification ou une saisie sensible", "credential-keyword")

        query_params = parse_qs(p.query, keep_blank_values=True)
        redirect_names = {
            "redirect", "redirect_url", "url", "next",
            "return", "returnurl", "continue", "target", "dest"
        }

        if any(key.lower() in redirect_names for key in query_params):
            add(12, "Paramètre de redirection détecté : destination finale non vérifiée", "redirect-parameter")

        # Examiner le chemin principal et les destinations de redirection,
        # apr?s d?codage URL, sans visiter ni t?l?charger aucune ressource.
        query_params = parse_qs(p.query, keep_blank_values=True)
        redirect_names = {
            "redirect", "redirect_url", "url", "next",
            "return", "returnurl", "continue", "target", "dest"
        }

        analysis_targets = [unquote(p.path).lower()]
        for key, values in query_params.items():
            if key.lower() in redirect_names:
                for value in values:
                    analysis_targets.append(unquote(value).lower())

        dangerous_extensions = "|".join(
            re.escape(ext) for ext in sorted(BAD_EXT, key=len, reverse=True)
        )
        double_ext = re.compile(
            r"\.(?:pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|txt)\.("
            + dangerous_extensions + r")(?:$|[?#&])"
        )
        executable_ext = re.compile(
            r"\.(" + dangerous_extensions + r")(?:$|[?#&])"
        )

        found_double_extension = False
        found_executable_extension = set()

        for target in analysis_targets:
            match_double = double_ext.search(target)
            if match_double:
                found_double_extension = True
                found_executable_extension.add(match_double.group(1))

            for match in executable_ext.finditer(target):
                found_executable_extension.add(match.group(1))

        if found_double_extension:
            add(30, "Double extension pouvant masquer un fichier dangereux", "double-extension")

        if found_executable_extension:
            extensions = ", ".join(sorted(found_executable_extension))
            add(
                28,
                f"Lien ou destination de redirection vers un fichier potentiellement dangereux ({extensions})",
                "executable-download"
            )

        if len(p.query) > 300:
            add(8, "Chaîne de paramètres particulièrement longue", "long-query")

        if re.search(r"(.)\1{5,}", ascii_host):
            add(8, "Répétition inhabituelle de caractères dans le domaine", "repeated-host-chars")

        if len(original) > 2048 and "long-url" not in indicators:
            add(10, "URL exceptionnellement longue", "long-url")

    except Exception:
        add(25, "URL mal formée ou impossible à analyser", "malformed-url")

    score = min(100, max(0, score))

    if score >= 60:
        verdict = "malveillant"
        confidence = "élevée" if len(indicators) >= 2 else "moyenne"
    elif score >= 20:
        verdict = "suspect"
        confidence = "moyenne"
    else:
        verdict = "inconnu"
        confidence = "faible"

    return {
        "url": original,
        "normalized_url": candidate,
        "verdict": verdict,
        "score": score,
        "confidence": confidence,
        "reasons": reasons or [
            "Aucun indicateur heuristique détecté. Cela ne prouve pas que le lien est sûr."
        ],
        "indicators": indicators,
        "analysis_mode": "local-heuristics",
        "external_submission": False,
        "reputation_status": reputation_status,
        "redirect_analysis": "Non effectuée : aucune URL n'est visitée.",
        "disclaimer": (
            "Analyse statique heuristique locale. Aucune réputation externe, "
            "destination finale ou activité réelle du site n'a été vérifiée. "
            "L'absence d'indicateur ne garantit pas la sécurité."
        )
    }

def risk_score(asset: dict, cve_count=0, critical_cve=0, high_events=0) -> dict:
    factors=[]; score=0
    if asset.get("status")!="online": score+=10; factors.append("Agent/actif non récemment observé (+10)")
    ports=asset.get("listening_ports",[]) or []
    risky={21:10,23:18,445:12,3389:12,5900:15,6379:15,9200:12,27017:12}
    for p in ports:
        n=p.get("port")
        if n in risky: score+=risky[n]; factors.append(f"Port sensible en écoute : {n} (+{risky[n]})")
    if cve_count: score+=min(30,cve_count*4); factors.append(f"Correspondances CVE potentielles/confirmées : {cve_count}")
    if critical_cve: score+=min(25,critical_cve*10); factors.append(f"CVE critiques : {critical_cve}")
    if high_events: score+=min(20,high_events*5); factors.append(f"Événements haute sévérité : {high_events}")
    score=min(100,score)
    return {"score":score,"level":"critique" if score>=75 else "élevé" if score>=50 else "modéré" if score>=25 else "faible","factors":factors}


def detect_event(event: dict) -> list:
    msg=(str(event.get("message",""))+" "+str(event.get("event_type",""))).lower()
    rules=[("multiple_failed_logons",["failed login","authentication failure","logon failure","échec de connexion","failed password"],"high","T1110"),
           ("privilege_change",["sudo","privilege","administrator group","added to administrators","usermod -aG"],"medium","T1098"),
           ("security_tool_disabled",["defender disabled","firewall disabled","auditd stopped","antivirus disabled"],"critical","T1562"),
           ("suspicious_persistence",["run key","startup folder","scheduled task created","cron.d","systemd service enabled"],"high","T1053"),
           ("possible_data_exfiltration",["large outbound","mass download","archive created","7z a","rclone"],"medium","T1041")]
    out=[]
    for name,terms,severity,technique in rules:
        hits=[x for x in terms if x in msg]
        if hits: out.append({"rule":name,"severity":severity,"mitre_attack":technique,"evidence":hits,"message":"Motif détecté dans un événement collecté ; investigation requise."})
    return out
