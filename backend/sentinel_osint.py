"""SENTINEL Expert - OSINT and breach checks.
Uses Python standard library only. No database persistence.
"""
import hashlib
import ipaddress
import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
import ssl
import certifi


USER_AGENT = "SENTINEL-Expert/0.2.0"
SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())
SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

HTML_SIGNATURES = {
    r"wp-content|wp-includes": "WordPress",
    r"Drupal.settings": "Drupal",
    r"__NEXT_DATA__": "Next.js",
    r"data-reactroot|react-dom": "React",
    r"ng-version": "Angular",
    r"cdn.shopify.com": "Shopify",
    r"laravel_session": "Laravel",
    r"django": "Django",
}

HEADER_SIGNATURES = {
    "Server": {
        r"nginx": "Nginx",
        r"apache": "Apache HTTP Server",
        r"cloudflare": "Cloudflare",
        r"Microsoft-IIS": "Microsoft IIS",
    },
    "X-Powered-By": {
        r"PHP": "PHP",
        r"Express": "Express.js",
        r"ASP.NET": "ASP.NET",
    },
}


def valid_domain(domain):
    domain = domain.strip().lower().rstrip(".")
    if not domain or len(domain) > 253 or "@" in domain or "/" in domain:
        return False
    labels = domain.split(".")
    return len(labels) >= 2 and all(
        label and len(label) <= 63
        and label[0].isalnum() and label[-1].isalnum()
        and all(c.isalnum() or c == "-" for c in label)
        for label in labels
    )


def _request(url, headers=None, timeout=12, limit=3_000_000):
    request_headers = {"User-Agent": USER_AGENT}
    if headers:
        request_headers.update(headers)
    req = urllib.request.Request(url, headers=request_headers)
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CONTEXT) as response:
        body = response.read(limit + 1)
        if len(body) > limit:
            body = body[:limit]
        return response.status, response.headers, body


def _clean_names(values, domain):
    found = set()
    for raw in values:
        for item in str(raw).replace(",", "\n").splitlines():
            name = item.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name or any(x in name for x in ("@", "/", ":")):
                continue
            if name == domain or name.endswith("." + domain):
                found.add(name)
    return found


def get_subdomains(domain):
    domain = domain.strip().lower().rstrip(".")
    if not valid_domain(domain):
        raise ValueError("Nom de domaine invalide.")

    headers = {"Accept": "text/plain, application/json"}
    errors = []

    try:
        _, _, body = _request(
            f"https://crt.live/txt/{urllib.parse.quote(domain, safe='.')}",
            headers=headers, timeout=20
        )
        names = _clean_names(body.decode("utf-8", "replace").splitlines(), domain)
        if names:
            return sorted(names)
    except Exception as exc:
        errors.append("crt.live indisponible")

    try:
        query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
        _, _, body = _request(
            "https://crt.sh/?" + query,
            headers=headers, timeout=20
        )
        data = json.loads(body.decode("utf-8", "replace"))
        if not isinstance(data, list):
            raise ValueError("Réponse CT invalide")
        names = _clean_names(
            (entry.get("name_value", "") for entry in data if isinstance(entry, dict)),
            domain
        )
        if names:
            return sorted(names)
    except Exception:
        errors.append("crt.sh indisponible")

    if errors:
        raise RuntimeError("Les sources Certificate Transparency ne répondent pas.")
    return []


def _public_dns(host):
    """Reject non-public targets before making an HTTP technology request."""
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses = {record[4][0] for record in records}
        return bool(addresses) and all(
            ipaddress.ip_address(address).is_global for address in addresses
        )
    except (OSError, ValueError):
        return False



def geolocate_hosts(hosts, max_ips=12):
    """Resolve authorized domain hosts and geolocate public IPs via HTTPS."""
    grouped = {}

    for host in list(dict.fromkeys(hosts))[:30]:
        host = str(host).strip().lower().rstrip(".")
        if not valid_domain(host):
            continue

        try:
            records = socket.getaddrinfo(
                host, None, type=socket.SOCK_STREAM
            )
        except (OSError, ValueError):
            continue

        for record in records:
            try:
                address = ipaddress.ip_address(record[4][0])
            except ValueError:
                continue

            # Never send private, reserved, loopback or non-public IPs.
            if not address.is_global:
                continue

            ip = str(address)
            if ip not in grouped and len(grouped) >= max_ips:
                continue

            item = grouped.setdefault(ip, {
                "ip": ip,
                "hosts": [],
                "latitude": None,
                "longitude": None,
                "city": None,
                "region": None,
                "country": None,
                "isp": None,
                "org": None,
                "geo_error": None,
            })
            if host not in item["hosts"]:
                item["hosts"].append(host)

    results = []
    for ip, item in grouped.items():
        try:
            url = "https://ipwho.is/" + urllib.parse.quote(ip, safe=":")
            request = urllib.request.Request(
                url, headers={"User-Agent": USER_AGENT}
            )
            with urllib.request.urlopen(
                request, timeout=5, context=SSL_CONTEXT
            ) as response:
                geo = json.loads(response.read(256_000).decode("utf-8"))

            if geo.get("success") is True:
                item.update({
                    "latitude": geo.get("latitude"),
                    "longitude": geo.get("longitude"),
                    "city": geo.get("city"),
                    "region": geo.get("region"),
                    "country": geo.get("country"),
                    "isp": (geo.get("connection") or {}).get("isp"),
                    "org": (geo.get("connection") or {}).get("org"),
                })
            else:
                item["geo_error"] = geo.get(
                    "message", "G?olocalisation indisponible."
                )
        except Exception:
            item["geo_error"] = "Service de g?olocalisation temporairement indisponible."

        results.append(item)

    return results


def detect_technologies(domain):
    domain = domain.strip().lower().rstrip(".")
    if not valid_domain(domain):
        raise ValueError("Nom de domaine invalide.")

    result = {
        "url": f"https://{domain}",
        "technologies": [],
        "security_headers": {},
        "status_code": None,
    }

    if not _public_dns(domain):
        result["error"] = "Le domaine ne résout pas vers une adresse IP publique."
        return result

    try:
        status, headers, body = _request(
            f"https://{domain}",
            headers={"Accept": "text/html"},
            timeout=10,
            limit=200_000,
        )
    except urllib.error.HTTPError as exc:
        status, headers = exc.code, exc.headers
        body = exc.read(200_000)
    except Exception:
        result["error"] = "Le site n'a pas pu être interrogé en HTTPS."
        return result

    result["status_code"] = status
    technologies = set()
    header_dict = dict(headers.items())

    for header, signatures in HEADER_SIGNATURES.items():
        value = headers.get(header, "")
        for pattern, technology in signatures.items():
            if re.search(pattern, value, re.IGNORECASE):
                technologies.add(technology)

    html = body.decode("utf-8", "replace")
    for pattern, technology in HTML_SIGNATURES.items():
        if re.search(pattern, html, re.IGNORECASE):
            technologies.add(technology)

    result["technologies"] = sorted(technologies)
    result["security_headers"] = {
        name: bool(headers.get(name)) for name in SECURITY_HEADERS
    }
    result["server_header"] = header_dict.get("Server", "")
    return result


def check_password_pwned(password):
    """HIBP k-anonymity: only the first five SHA-1 hex characters are sent."""
    if not password or len(password) > 1024:
        raise ValueError("Mot de passe vide ou trop long.")

    digest = hashlib.sha1(
        password.encode("utf-8"), usedforsecurity=False
    ).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]

    _, _, body = _request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"Add-Padding": "true"},
        timeout=12,
        limit=1_000_000,
    )

    for line in body.decode("ascii", "replace").splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0].upper() == suffix:
            return {"pwned": True, "times_seen": int(parts[1])}

    return {"pwned": False, "times_seen": 0}


def check_email_breaches(email):
    """V?rifie les fuites d'une adresse via Orelys, sans persistance locale."""
    email = email.strip()
    if not email or len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ValueError("Adresse e-mail invalide.")

    url = "https://api.orelys.io/v1/breaches/check"
    body = json.dumps({"email": email}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=60, context=SSL_CONTEXT) as response:
            data = json.loads(response.read(2_000_000).decode("utf-8"))

        if not isinstance(data, dict):
            raise RuntimeError("R?ponse Orelys invalide.")
        if not all(key in data for key in ("found", "count", "hidden", "breaches")):
            raise RuntimeError("R?ponse Orelys incompl?te.")

        return {"email": email, **data}

    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise RuntimeError("Limite de requ?tes Orelys atteinte. R?essaie dans une minute.")
        raise RuntimeError(f"Service Orelys indisponible (HTTP {exc.code}).")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Connexion ? Orelys impossible : {exc.reason}")
    except TimeoutError:
        raise RuntimeError("D?lai d?pass? lors de la v?rification Orelys.")
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise RuntimeError("Orelys a renvoy? une r?ponse illisible.")


