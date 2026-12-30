# Roadmap SENTINEL Expert

## Livré dans v0.2.0
- [x] Socle v0.1 : API FastAPI, SQLite, agents Windows/Linux, inventaire, ports, événements et découverte TCP autorisée.
- [x] Analyse statique locale des URL : phishing/usurpation de marque, domaines/punycode, raccourcisseurs, redirections, schémas non web et téléchargements exécutables.
- [x] Historique des analyses URL avec verdict, score, raisons et confiance.
- [x] Règles initiales de détection sur événements collectés, avec sévérité et références MITRE ATT&CK.
- [x] Audit non destructif des ports/services exposés et recommandations de remédiation.
- [x] Score de risque explicable par actif (première version heuristique).
- [x] Import manuel du catalogue CISA Known Exploited Vulnerabilities (KEV).
- [x] Exports inventaire CSV/JSON/Excel et rapport PDF.

## À construire pour une couverture approfondie
- [ ] Réputation URL multi-sources configurable (VirusTotal, Google Safe Browsing, URLhaus), avec clés API, consentement et politique de confidentialité.
- [ ] Analyse sandbox isolée des fichiers/URLs, suivi des redirections et analyse DNS/TLS sans exécution sur le poste utilisateur.
- [ ] NVD API 2.0 : synchronisation CVE, CPE, plages de versions affectées, CVSS, correctifs et matching fiable par éditeur/produit/version.
- [ ] Corrélation CVE-actifs uniquement lorsque les identifiants CPE et plages de versions sont suffisamment précis ; nom seul = correspondance potentielle.
- [ ] Contrôles de configuration Windows/Linux approfondis, preuves, historique et vérification des corrections.
- [ ] Collecteurs Windows Event Log et journald/syslog enrichis, règles Sigma, corrélation multi-événements et alerting.
- [ ] Risk Engine contextualisé (criticité métier, exposition, KEV, CVSS, confiance, compensating controls).
- [ ] Cartographie sites, VLAN, sous-réseaux, dépendances et visualisation.
- [ ] Rapports PDF/Excel personnalisables, rapports par actif et flotte.

## Durcissement obligatoire avant production
- [ ] Authentification utilisateur, rôles RBAC, MFA et audit trail administratif.
- [ ] Jetons d'agents persistants, hashés, révocables et rotation ; ne pas utiliser le stockage mémoire actuel comme mécanisme de production.
- [ ] HTTPS obligatoire hors boucle locale, secrets via coffre, CORS restreint et limitation de débit.
- [ ] Validation serveur des CIDR autorisés, journalisation, sauvegardes, migrations et tests automatisés.
- [ ] Déploiement cloisonné, mises à jour signées, supervision et plan de réponse à incident.

**Limite de détection :** aucune solution ne peut promettre la détection de tous les liens malveillants ou de tous les types d'attaques. L'analyse locale est heuristique et peut produire des faux positifs/négatifs. Un verdict « non détecté » ne signifie jamais « sûr ».
