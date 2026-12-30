# SENTINEL Expert v0.2.0

Plateforme locale de visibilité et de diagnostic défensif pour les équipements Windows/Linux et les réseaux explicitement autorisés.

## Fonctionnalités de cette version

- **Inventaire & supervision** : agent Windows/Linux, matériel, OS, logiciels, interfaces, CPU/RAM/disque, uptime, ports en écoute, événements système et heartbeat.
- **Découverte réseau** : vérifications TCP simples, bornées à 256 adresses et 64 ports par scan.
- **Analyse de liens** : analyse statique locale des URL soumises dans le tableau de bord ou via API. Indicateurs : schéma non web, IP littérale, punycode, domaines inhabituels, usurpation de marques connues, raccourcisseurs, paramètres de redirection, pages de connexion, extensions exécutables et URL obfusquées.
- **Threat Detection initiale** : règles heuristiques sur les événements remontés par les agents, avec sévérité et références MITRE ATT&CK.
- **CVE Intelligence initiale** : recherche ponctuelle NVD API 2.0 et import du catalogue CISA KEV. Le catalogue KEV identifie des vulnérabilités exploitées connues ; cela ne prouve pas qu'un actif donné est vulnérable.
- **Audit & risque** : contrôles non destructifs ciblés, preuves, recommandations et score heuristique explicable par actif.
- **Cartographie logique** : regroupement des actifs par site et sous-réseau renseignés.
- **Exports** : JSON, CSV, Excel et rapport PDF.

## Installation Windows PowerShell

```powershell
cd .\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SENTINEL_ENROLLMENT_TOKEN="remplacer-par-un-secret-long-et-aleatoire"
python -m uvicorn app:app --host 127.0.0.1 --port 8000 --reload
```

Ouvrir `http://127.0.0.1:8000` et `http://127.0.0.1:8000/docs`.

## Installation Linux

```bash
cd backend
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export SENTINEL_ENROLLMENT_TOKEN="remplacer-par-un-secret-long-et-aleatoire"
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

## Agent

Sur chaque machine autorisée, installer `agent/requirements.txt`, puis définir `SENTINEL_SERVER` et `SENTINEL_ENROLLMENT_TOKEN` avant de lancer `python agent/agent.py`. Pour un agent distant sur le LAN, le serveur devra écouter sur une interface LAN et être protégé par le pare-feu ; ne pas l'exposer sur Internet.

## Analyse d'un lien

Dans le tableau de bord, coller l'URL dans le module « Analyse des liens ». API : `POST /api/url/analyze` avec `{"url":"https://example.org/path"}`. L'analyse est locale : SENTINEL ne visite pas la cible et ne transmet pas l'URL à un service externe. Elle fournit un score heuristique et des raisons explicables. Un raccourcisseur est signalé comme destination masquée, mais sa destination n'est pas suivie automatiquement.

## CVE / KEV

- Bouton « Synchroniser CISA KEV » ou `POST /api/cve/sync/kev` : télécharge le catalogue public CISA.
- Recherche NVD : `GET /api/cve/nvd/search?q=OpenSSH` (maximum 20 résultats par requête).
- Catalogue : `GET /api/cve/catalog` ; état : `GET /api/cve/status`.

La recherche NVD par mot-clé n'est pas une corrélation machine/CPE. Une CVE ne doit être considérée comme confirmée qu'après vérification du produit, de l'éditeur, du CPE et de la plage de versions affectées. Cette version ne prétend pas faire cette corrélation automatiquement.

## Principales API

- `POST /api/url/analyze`, `GET /api/url/history`
- `GET /api/threat/findings`
- `POST /api/audit/run/{asset_id}`, `GET /api/audit/history`
- `GET /api/risk/assets`, `GET /api/network/map`
- `POST /api/cve/sync/kev`, `GET /api/cve/nvd/search?q=...`, `GET /api/cve/catalog`
- `GET /api/exports/assets.csv`, `/api/exports/assets.json`, `/api/exports/assets.xlsx`, `/api/exports/report.pdf`

## Limites importantes

**La détection de « tous les types d'attaques » ne peut pas être garantie.** Cette version fournit un premier moteur heuristique, pas un EDR, un SIEM complet, une sandbox ou un service de réputation mondial. Les faux positifs et faux négatifs sont possibles. « Non détecté » ne signifie jamais « sûr ». Pour couvrir davantage de familles de menaces, il faudra intégrer des flux de réputation URL (par exemple avec clés API et consentement), le suivi sécurisé des redirections, une sandbox isolée, des règles Sigma, les journaux Windows/Linux approfondis et la corrélation multi-sources.

Le score de risque et les contrôles d'audit sont des indicateurs initiaux, pas une certification de sécurité. Le module CVE ne réalise pas encore de matching CPE/version complet.

**Ne pas utiliser en production ni exposer à Internet en l'état.** Avant toute utilisation réelle : authentification utilisateur/RBAC, jetons d'agents persistants hashés et révocables, HTTPS, CORS restreint, rate limiting, validation stricte des CIDR autorisés côté serveur, journal d'administration, sauvegardes, migrations, tests et cloisonnement. Les jetons d'agents de ce MVP sont en mémoire et disparaissent au redémarrage.

Utiliser uniquement sur des systèmes et réseaux pour lesquels vous disposez d'une autorisation explicite.
