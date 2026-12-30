"""SENTINEL Expert - Password Strength Analyzer.
Local-only analysis. Passwords are never persisted or logged.
"""

import math
import re


COMMON_PASSWORDS = {
    "password", "password123", "123456", "123456789",
    "12345678", "qwerty", "azerty", "admin", "welcome",
    "letmein", "iloveyou", "motdepasse", "bonjour"
}

SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "azertyuiop",
)


def analyze_password(password: str) -> dict:
    """Analyze password characteristics without retaining the input."""

    if not isinstance(password, str):
        raise ValueError("Le mot de passe doit être une chaîne de caractères.")

    if not password:
        raise ValueError("Le mot de passe ne peut pas être vide.")

    if len(password) > 1024:
        raise ValueError("Le mot de passe dépasse la longueur maximale autorisée.")

    length = len(password)
    lower = any(c.islower() for c in password)
    upper = any(c.isupper() for c in password)
    digits = any(c.isdigit() for c in password)
    symbols = any(not c.isalnum() and not c.isspace() for c in password)
    spaces = any(c.isspace() for c in password)

    classes = {
        "minuscules": lower,
        "majuscules": upper,
        "chiffres": digits,
        "symboles": symbols,
        "espaces": spaces,
    }

    class_count = sum(classes.values())

    alphabet_size = 0
    if lower:
        alphabet_size += 26
    if upper:
        alphabet_size += 26
    if digits:
        alphabet_size += 10
    if symbols:
        alphabet_size += 33
    if spaces:
        alphabet_size += 1

    entropy = (
        length * math.log2(alphabet_size)
        if alphabet_size > 0 else 0.0
    )

    score = 0
    score += min(40, length * 3)
    score += min(30, class_count * 6)
    score += min(30, int(entropy / 3))

    findings = []
    recommendations = []

    lowered = password.lower()

    if lowered in COMMON_PASSWORDS:
        score = min(score, 5)
        findings.append("Mot de passe présent dans une liste de mots de passe courants.")
        recommendations.append("Choisir une combinaison totalement différente et imprévisible.")

    if length < 12:
        findings.append("Longueur insuffisante.")
        recommendations.append("Utiliser au moins 12 caractères, idéalement 16 ou davantage.")

    if class_count < 3:
        findings.append("Diversité limitée des caractères.")
        recommendations.append("Diversifier les types de caractères ou utiliser une longue phrase secrète.")

    if len(set(password)) <= 2 and length >= 4:
        score = max(0, score - 25)
        findings.append("Trop peu de caractères distincts.")
        recommendations.append("Éviter les répétitions excessives.")

    if re.search(r"(.)\1{3,}", password):
        score = max(0, score - 15)
        findings.append("Répétition excessive de caractères.")
        recommendations.append("Éviter les suites de caractères répétés.")

    compact = lowered.replace(" ", "")
    for sequence in SEQUENCES:
        if any(
            sequence[i:i + 4] in compact
            or sequence[i:i + 4][::-1] in compact
            for i in range(len(sequence) - 3)
        ):
            score = max(0, score - 15)
            findings.append("Séquence prévisible détectée.")
            recommendations.append("Éviter les suites clavier ou numériques.")
            break

    if re.search(r"19\d{2}|20\d{2}", password):
        score = max(0, score - 5)
        findings.append("Année potentiellement prévisible détectée.")
        recommendations.append("Éviter les dates et années faciles à deviner.")

    score = max(0, min(100, score))

    if score < 30:
        strength = "Faible"
        risk = "Critique"
    elif score < 50:
        strength = "Moyen"
        risk = "Élevé"
    elif score < 75:
        strength = "Bon"
        risk = "Modéré"
    else:
        strength = "Fort"
        risk = "Faible"

    if not recommendations:
        recommendations.append(
            "Conserver un mot de passe unique et utiliser un gestionnaire de mots de passe."
        )

    return {
        "score": score,
        "strength": strength,
        "risk_level": risk,
        "length": length,
        "character_classes": classes,
        "character_class_count": class_count,
        "entropy_bits": round(entropy, 2),
        "entropy_note": (
            "Estimation théorique basée sur la taille de l'alphabet. "
            "Elle ne mesure pas la prévisibilité réelle d'un mot de passe humain."
        ),
        "findings": findings,
        "recommendations": recommendations,
        "password_stored": False,
    }
