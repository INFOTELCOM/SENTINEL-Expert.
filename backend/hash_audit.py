"""SENTINEL Expert - Hash Algorithm Audit.
Identifies hash formats and evaluates their security parameters.
Never cracks, reverses, stores or logs supplied hashes.
"""

import re


WEAK_ALGORITHMS = {"MD5", "SHA-1", "NTLM"}

def audit_hash(hash_value: str, declared_algorithm: str = None) -> dict:
    if not isinstance(hash_value, str) or not hash_value:
        raise ValueError("Une empreinte est nécessaire.")

    if len(hash_value) > 4096:
        raise ValueError("Empreinte trop longue.")

    value = hash_value.strip()
    algorithm = "Inconnu"
    confidence = "Faible"
    risk = "Indéterminé"
    findings = []
    recommendations = []
    parameters = {}

    # Formats Argon2
    if value.startswith("$argon2id$") or value.startswith("$argon2i$") or value.startswith("$argon2d$"):
        parts = value.split("$")
        algorithm = parts[1].upper()
        confidence = "Élevée"

        if len(parts) >= 4:
            for item in parts[3].split(","):
                if "=" in item:
                    key, val = item.split("=", 1)
                    if key in ("m", "t", "p") and val.isdigit():
                        parameters[key] = int(val)

        if algorithm == "ARGON2ID":
            memory = parameters.get("m", 0)
            iterations = parameters.get("t", 0)
            parallelism = parameters.get("p", 0)

            if memory >= 19456 and iterations >= 2 and parallelism >= 1:
                risk = "Faible"
            else:
                risk = "Élevé"
                findings.append("Paramètres Argon2id inférieurs aux recommandations minimales.")
                recommendations.append("Viser au minimum 19 MiB de mémoire, 2 itérations et 1 voie.")
        else:
            risk = "Modéré"
            findings.append("Argon2i ou Argon2d détecté au lieu d'Argon2id.")
            recommendations.append("Préférer Argon2id pour le stockage des mots de passe.")

    # bcrypt
    elif re.match(r"^\$2[aby]\$\d{2}\$", value):
        algorithm = "BCRYPT"
        confidence = "Élevée"
        match = re.match(r"^\$2[aby]\$(\d{2})\$", value)
        cost = int(match.group(1))
        parameters["cost"] = cost

        if cost >= 12:
            risk = "Faible"
        else:
            risk = "Élevé"
            findings.append("Coût bcrypt inférieur à 12.")
            recommendations.append("Augmenter le coût bcrypt à au moins 12 et mesurer les performances.")

    # PBKDF2 formats
    elif value.startswith("pbkdf2_sha256$") or value.startswith("pbkdf2_sha512$"):
        parts = value.split("$")
        algorithm = "PBKDF2-" + parts[0].split("_")[-1].upper()
        confidence = "Élevée"

        if len(parts) > 1 and parts[1].isdigit():
            parameters["iterations"] = int(parts[1])

    elif value.startswith("$pbkdf2-sha256$") or value.startswith("$pbkdf2-sha512$"):
        parts = value.split("$")
        algorithm = "PBKDF2-" + parts[1].split("-")[-1].upper()
        confidence = "Élevée"

        if len(parts) > 2 and parts[2].isdigit():
            parameters["iterations"] = int(parts[2])

    elif value.startswith("pbkdf2:"):
        match = re.match(r"^pbkdf2:([a-zA-Z0-9_-]+):(\d+)\$", value)
        if match:
            algorithm = "PBKDF2-" + match.group(1).upper()
            parameters["iterations"] = int(match.group(2))
            confidence = "Élevée"

    # scrypt
    elif value.startswith("scrypt:") or value.startswith("$scrypt$"):
        algorithm = "SCRYPT"
        confidence = "Moyenne"
        risk = "À examiner"
        findings.append("Format scrypt reconnu ; paramètres complets à vérifier.")
        recommendations.append("Vérifier N, r, p et la mémoire consommée.")

    # Hashes hexadécimaux : identification indicative uniquement
    elif re.fullmatch(r"[0-9a-fA-F]+", value):
        length = len(value)

        candidates = {
            32: "MD5",
            40: "SHA-1",
            64: "SHA-256",
            96: "SHA-384",
            128: "SHA-512",
        }

        if length in candidates:
            algorithm = candidates[length]
            confidence = "Faible"
            findings.append("Format hexadécimal compatible avec plusieurs usages : identification non certaine.")
            recommendations.append("Confirmer l'algorithme à partir de la configuration qui a produit cette empreinte.")
        else:
            findings.append("Longueur hexadécimale non reconnue.")

    # Algorithme explicitement déclaré
    if declared_algorithm:
        normalized = declared_algorithm.strip().upper().replace("_", "-")
        allowed = {
            "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512",
            "BCRYPT", "ARGON2ID", "ARGON2I", "ARGON2D",
            "PBKDF2-SHA256", "PBKDF2-SHA512", "SCRYPT", "NTLM"
        }
        if normalized not in allowed:
            raise ValueError("Algorithme déclaré non pris en charge.")
        algorithm = normalized
        confidence = "Déclarée"

    if algorithm in WEAK_ALGORITHMS:
        risk = "Critique"
        findings.append("Algorithme cryptographique obsolète ou inadapté au stockage des mots de passe.")
        recommendations.append("Migrer vers Argon2id, bcrypt, scrypt ou PBKDF2 correctement configuré.")

    elif algorithm in ("SHA-256", "SHA-384", "SHA-512"):
        risk = "Élevé"
        findings.append("Fonction de hachage rapide, non adaptée seule au stockage des mots de passe.")
        recommendations.append("Utiliser une fonction dédiée au hachage des mots de passe avec sel et coût configurable.")

    elif algorithm.startswith("PBKDF2-"):
        iterations = parameters.get("iterations", 0)
        minimum = 600000 if algorithm == "PBKDF2-SHA256" else 210000

        if iterations >= minimum:
            risk = "Faible"
        else:
            risk = "Élevé"
            findings.append("Nombre d'itérations inférieur au seuil de référence.")
            recommendations.append("Augmenter le nombre d'itérations selon les recommandations OWASP et les capacités du système.")

    elif algorithm == "SCRYPT" and risk == "À examiner":
        pass

    elif algorithm == "BCRYPT" and risk == "Indéterminé":
        risk = "À examiner"

    elif algorithm == "ARGON2ID" and risk == "Indéterminé":
        risk = "Élevé"
        findings.append("Paramètres Argon2id incomplets ou non interprétables.")
        recommendations.append("Vérifier la configuration Argon2id complète.")

    if not recommendations and risk == "Faible":
        recommendations.append("Conserver les paramètres actuels et réévaluer régulièrement leur adéquation.")

    return {
        "algorithm": algorithm,
        "confidence": confidence,
        "risk_level": risk,
        "parameters": parameters,
        "findings": findings,
        "recommendations": recommendations,
        "hash_stored": False,
        "cracking_performed": False,
    }


def audit_algorithm(algorithm: str, parameters: dict = None) -> dict:
    """Audit configuration metadata only. No password or hash is required."""

    if not isinstance(algorithm, str) or not algorithm.strip():
        raise ValueError("Algorithme obligatoire.")

    if parameters is not None and not isinstance(parameters, dict):
        raise ValueError("Les paramètres doivent être un objet.")

    parameters = parameters or {}
    name = algorithm.strip().upper().replace("_", "-")

    allowed = {
        "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512",
        "NTLM", "BCRYPT", "ARGON2ID", "ARGON2I",
        "ARGON2D", "PBKDF2-SHA256", "PBKDF2-SHA512", "SCRYPT"
    }

    if name not in allowed:
        raise ValueError("Algorithme non pris en charge.")

    for key, value in parameters.items():
        if not isinstance(key, str) or not isinstance(value, int) or isinstance(value, bool):
            raise ValueError("Les paramètres doivent être des entiers nommés.")
        if value < 0 or value > 2147483647:
            raise ValueError("Paramètre hors limites.")

    findings = []
    recommendations = []
    risk = "Faible"

    if name in {"MD5", "SHA-1", "NTLM"}:
        risk = "Critique"
        findings.append("Algorithme obsolète ou inadapté au stockage des mots de passe.")
        recommendations.append("Migrer vers Argon2id, bcrypt, scrypt ou PBKDF2 configuré.")

    elif name in {"SHA-256", "SHA-384", "SHA-512"}:
        risk = "Critique"
        findings.append("Fonction rapide non adaptée seule au stockage des mots de passe.")
        recommendations.append("Utiliser une fonction dédiée au hachage des mots de passe.")

    elif name == "BCRYPT":
        cost = parameters.get("cost", 0)
        if cost < 12:
            risk = "Élevé"
            findings.append("Coût bcrypt inférieur à 12 ou absent.")
            recommendations.append("Configurer un coût bcrypt d'au moins 12 et mesurer les performances.")

    elif name == "ARGON2ID":
        memory = parameters.get("memory_kib", 0)
        iterations = parameters.get("time_cost", 0)
        parallelism = parameters.get("parallelism", 0)
        if memory < 19456 or iterations < 2 or parallelism < 1:
            risk = "Élevé"
            findings.append("Paramètres Argon2id incomplets ou inférieurs au seuil de référence.")
            recommendations.append("Viser au minimum 19 MiB, 2 itérations et 1 voie.")

    elif name in {"ARGON2I", "ARGON2D"}:
        risk = "Modéré"
        findings.append("Variante différente d'Argon2id.")
        recommendations.append("Privilégier Argon2id pour le stockage des mots de passe.")

    elif name == "PBKDF2-SHA256":
        if parameters.get("iterations", 0) < 600000:
            risk = "Élevé"
            findings.append("Nombre d'itérations PBKDF2-SHA256 insuffisant.")
            recommendations.append("Viser au moins 600 000 itérations.")

    elif name == "PBKDF2-SHA512":
        if parameters.get("iterations", 0) < 210000:
            risk = "Élevé"
            findings.append("Nombre d'itérations PBKDF2-SHA512 insuffisant.")
            recommendations.append("Viser au moins 210 000 itérations.")

    elif name == "SCRYPT":
        n = parameters.get("n", 0)
        r = parameters.get("r", 0)
        p = parameters.get("p", 0)
        if n < 131072 or r < 8 or p < 1:
            risk = "Élevé"
            findings.append("Paramètres scrypt inférieurs au seuil de référence.")
            recommendations.append("Évaluer au minimum N=131072, r=8 et p=1 selon les ressources disponibles.")

    if not recommendations:
        recommendations.append("Conserver la configuration et réévaluer régulièrement son adéquation.")

    return {
        "algorithm": name,
        "parameters": parameters,
        "risk_level": risk,
        "findings": findings,
        "recommendations": recommendations,
        "hash_required": False,
        "hash_stored": False,
        "cracking_performed": False
    }
