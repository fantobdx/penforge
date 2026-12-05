# Analyse comparative : yogsec/Hacking-Tools vs PenForge

Document de référence interne. Rédigé le 2026-12-05.

## 1. Résumé exécutif

[yogsec/Hacking-Tools](https://github.com/yogsec/Hacking-Tools) est un catalogue de **994 entrées réparties en 53 catégories** (information gathering, dark web, threat intel, wireless, télécom/5G, satellite, réseau, sniffing, analyse de vulnérabilités, web, mobile, cloud, conteneurs/K8s, supply chain, mots de passe, ingénierie sociale, exploitation, exploitation binaire, reverse engineering, forensics, malware, IR, red team, etc.). C'est une liste d'outils à utiliser manuellement, sans orchestration ni logique de pipeline.

**PenForge n'est pas un catalogue d'outils : c'est un orchestrateur de pentest automatisé.** Il exécute déjà, en pipeline Celery avec dépendances et vérification, l'équivalent de plus de 30 outils tirés de ces mêmes catégories (nmap, theHarvester, subfinder, httpx, nuclei, sqlmap, wpscan, nikto, wapiti, sslscan/sslyze, gitleaks, trufflehog, hydra, Metasploit, sherlock/maigret/holehe, etc.), et ajoute une couche que presque aucun outil individuel du catalogue n'a : corrélation de findings entre étapes, vérification active des positifs (XSS reflétée réellement exécutée via Playwright, SSRF confirmée par callback OOB, SQLi confirmée par sqlmap et non par heuristique), triage et relecture par IA (Claude Code CLI), scoring CVSS recalculé par bibliothèque dédiée (pas inventé par un modèle), et routage Tor natif par étape.

La comparaison brute « PenForge a 35 steps contre 994 outils listés » n'a donc pas de sens : la quasi-totalité des 994 entrées sont hors du périmètre fonctionnel de PenForge (wireless/RF/satellite/télécom, reverse engineering binaire, forensics, malware analysis, red-team C2 avancé, ingénierie sociale de masse) ou sont déjà couvertes par un équivalent dans le pipeline. Le travail utile n'est pas « ajouter plus d'outils » mais **élargir le scope de ce que PenForge sait tester automatiquement** (réseau interne/Windows-AD, cloud/conteneurs, API) tout en gardant la discipline d'orchestration/vérification qui le distingue.

**Les 5 lacunes les plus importantes** (détaillées en section 4) :
1. Aucun test Active Directory/Windows interne (SMB, LDAP, Kerberos) malgré nmap qui détecte ces ports sans les exploiter.
2. Aucun scan réel cloud/conteneurs/K8s (juste une recommandation textuelle sur SSRF vers métadonnées).
3. L'infrastructure OOB SSRF (`wapiti-endpoint` + `cloudflared`) est exposée publiquement en permanence dès `docker compose up`, pas seulement pendant un scan.
4. Metasploit tourne toujours en direct, jamais via Tor, sans option pour le changer.
5. `wpscan` nécessite une clé API ; sans elle, toute la chaîne WordPress (users, plugins, bruteforce, credential spray) est silencieusement désactivée.

## 2. Méthodologie

- **Hacking-Tools** : lecture intégrale du `README.md` de la branche `main` (seul fichier de contenu du dépôt — pas de sous-dossiers par catégorie). 994 entrées, 53 sections. Cette analyse ne détaille outil par outil que les catégories pertinentes pour le scope de PenForge (section 3) ; les autres sont mentionnées en une ligne (section 3.2).
- **PenForge** : inventaire fait en lisant le code source réel (steps, scheduler, runner/analyzers, Dockerfiles, docker-compose, config), pas la documentation. Chaque affirmation de ce rapport a été vérifiée par lecture directe de fichier, avec référence `fichier:ligne` quand c'est pertinent.
- **Point de méthode important** : une première passe automatisée (sous-agent) avait conclu à tort que `nuclei` n'était pas branché en step dans PenForge. Une vérification directe par `grep` sur `src/penforge/pentest/steps/__init__.py`, `runner.py` et `scheduler.py` a montré que `nuclei` est bien un step complet (binaire, analyzer `_analyze_nuclei`, dépendances déclarées). Cette correction illustre la règle appliquée pour tout ce document : **aucune affirmation n'est publiée sans vérification ligne à ligne dans le code**, les suppositions générées par un LLM sur une codebase inconnue étant par nature peu fiables.

## 3. Cartographie catégorie par catégorie

### 3.1. Catégories pertinentes (comparaison détaillée)

| Catégorie Hacking-Tools | Équivalent PenForge actuel | Verdict | Meilleurs candidats du catalogue pour combler le trou |
|---|---|---|---|
| **Information Gathering** (43 outils) | `whois`, `theharvester`, `subfinder`, `httpx`, `domain_osint` (crt.sh + Wayback), modules `osint/{domain,email_lookup,image,phone,username}.py` | Partiellement couvert | Amass (cartographie plus large que subfinder), Censys/Netlas (recherche d'hôtes par signature, PenForge n'a que Shodan en option côté `scanvulns.py`) |
| **Dark Web & OSINT** (25 outils) | `sherlock`, `maigret`, `holehe` (module `osint/username.py`, `osint/email_lookup.py`) | Partiellement couvert | SpiderFoot (agrégation automatique multi-source, remplacerait une partie de `domain_osint.py` par un moteur plus complet) |
| **Threat Intelligence** (25 outils) | Aucun step/module dédié ; VirusTotal/Shodan ne sont que des clés API optionnelles consommées par `scanvulns.py` (`webvulnscan`) | Absent en tant que step autonome | ThreatFox/AlienVault OTX (IOC gratuits) pour enrichir `ioc/extract.py` en fin de scan avec une vraie corrélation IOC externe, pas seulement une extraction locale |
| **Network Security** (20 outils) | `nmap` (top-1000 TCP, un seul passage en pipeline normal ; CIDR via `penforge metasploit-auto`, CIDR+UDP via `penforge net-scan`, tous deux hors pipeline normal) | Couvert faiblement | IVRE pour un vrai historique d'assets réseau en base plutôt que des findings ponctuels (Masscan écarté : aucune occurrence dans le repo, correction d'une affirmation erronée de cette ligne dans une version antérieure de ce document) |
| **Sniffing & Spoofing** (20 outils) | Aucun | Absent — hors scope assumé (PenForge cible un domaine/host, pas un segment réseau local) | Non applicable sans changement de modèle de menace (nécessite accès réseau local, pas juste une cible distante) |
| **Vulnerability Analysis** (23 outils) | `nuclei`, `wapiti`, `nikto`, `sqlmap`, `sploitctl` (searchsploit offline), `gitleaks`/`trufflehog` (secrets) | Bien couvert pour le web | Trivy/Grype absents alors qu'ils figurent explicitement dans cette catégorie du catalogue et couvriraient conteneurs/dépendances (cf. section 4 et 5) |
| **Web Application Analysis** (25 outils) | `ffuf`/`dirb`/`dirsearch`, `whatweb`, `katana`, XSS (fork custom + Playwright), `wpscan`/`joomscan`/`droopescan`, `sqlmap` | Bien couvert, cœur de métier de PenForge | XSStrike cité par le catalogue pourrait remplacer/compléter le fork XSS custom (`XSSZypheron`, commit figé, payloads statiques — cf. section 4) |
| **Mobile Security** (18 outils) | Aucun | Absent — hors scope assumé | Non applicable sans changement de produit (PenForge scanne un domaine web, pas un binaire APK/IPA) |
| **Cloud Security** (13 outils) | Aucun step réel ; seulement une recommandation textuelle quand une IP de métadonnées cloud est évoquée dans un finding SSRF | Absent | Prowler/ScoutSuite nécessitent des credentials cloud (hors scope boîte noire) ; Trivy et Checkov sont les plus réalistes pour un scan boîte noire/gris (cf. section 5) |
| **Container & Kubernetes Security** (17 outils) | Aucun | Absent | Trivy (scan d'image si une image/registre est identifiable dans le scope), Kube-hunter si un endpoint Kubernetes exposé est détecté par nmap/httpx |
| **Supply Chain Security** (16 outils) | `gitleaks_repo` (secrets dans `.git` exposé) | Partiellement couvert | Syft/Trivy pour générer un SBOM si du code source est exposé (dump `.git` déjà fait par `gitleaks.py`), OpenSSF Scorecard si un dépôt GitHub est identifié dans le scope |
| **Password Attacks** (20 outils) | `hydra` (SSH/FTP uniquement, dans `credential_spray.py`), `wpscan` password-attack (`wp_bruteforce.py`) | Partiellement couvert | Hydra est déjà installé dans l'image worker : l'extension à RDP/SMB/MySQL/MSSQL est un quick win pur config, pas un nouvel outil (cf. section 5) |
| **Social Engineering Tools** (20 outils) | Aucun | Absent — hors scope assumé (PenForge est un scanner technique automatisé, pas une plateforme de phishing avec interaction humaine) | Non applicable |
| **Exploitation Tools** (20 outils) | `metasploit.py` (auto-matché par techno/version via `whatweb`), `sploitctl` (searchsploit) | Couvert pour l'exploitation opportuniste à bas risque | Les frameworks C2 (Sliver, Empire, Merlin) sont délibérément hors scope : PenForge vise la preuve d'exploitation (ouverture de session), pas le post-exploitation/C2 persistant — changement de modèle de menace, pas juste un outil à ajouter |

### 3.2. Catégories hors scope (mention seule)

Les catégories suivantes concernent des surfaces d'attaque que PenForge ne cible pas et ne devrait pas chercher à couvrir sans redéfinir son produit (il scanne un domaine/host distant en boîte noire/grise, pas un réseau local, un téléphone, un satellite ou un binaire) :

- **Top 10 Tools of 2026** (11) — vitrine généraliste, pas une catégorie technique.
- **Wireless Attacks** (37, deux listes) — nécessite une carte Wi-Fi et une proximité physique.
- **Telecom & 5G Security** (20), **Satellite & RF Security** (18) — nécessite du matériel SDR et un accès RF, aucun rapport avec un scan de domaine web.
- **Binary Exploitation** (15), **Reverse Engineering** (20, et la suite non détaillée ici) — analyse de binaires locaux, pas de surface web/réseau distante.
- **Social Engineering Tools** (20) — nécessite une interaction humaine (campagnes de phishing), pas un scan automatisé.
- Les 33 catégories restantes du catalogue (forensics, malware analysis, incident response, red-team C2 avancé, GRC/compliance, IoT/hardware, CTF, etc.) suivent la même logique : hors du modèle de menace actuel de PenForge (scan distant automatisé d'une cible web/réseau exposée), sauf la sous-partie Active Directory/Windows qui, elle, est pertinente et traitée en section 4 et 5 (PenForge peut légitimement rencontrer un SMB/LDAP exposé en externe lors d'un `nmap`).

## 4. Lacunes confirmées (vérifiées dans le code)

Chaque point ci-dessous a été vérifié par lecture directe du fichier cité, pas supposé.

1. **Aucun test Active Directory/Windows interne.** `nmap` (`src/penforge/pentest/steps/nmap.py`) détecte des ports SMB/RDP/LDAP et `_analyze_nmap` (`runner.py:269-318`) les signale comme « port dangereux », mais aucun step n'énumère réellement SMB/LDAP/Kerberos. Risque : une cible avec un contrôleur de domaine exposé en externe (cas réel en pentest externe) n'est jamais réellement testée au-delà d'un simple « port ouvert ».
2. **Aucun scan cloud/conteneurs réel.** Seule une ligne de recommandation textuelle apparaît pour SSRF vers `169.254.169.254` ; aucun outil (Trivy, Checkov, Kube-hunter) n'est jamais exécuté.
3. **Infra SSRF OOB exposée en permanence.** `docker-compose.yml:163-182` : `wapiti-endpoint` + `cloudflared` démarrent avec `restart: unless-stopped` dès `docker compose up -d`, et le tunnel `cloudflared` (`tunnel --url http://wapiti-endpoint:80 --metrics 0.0.0.0:2000`) n'a **aucune authentification** — le service reste accessible publiquement même hors scan actif. Risque opérationnel réel (callback SSRF reçu d'une source non liée à un scan en cours).
4. **Metasploit toujours hors Tor, sans option.** `src/penforge/pentest/steps/metasploit.py:184` : `proxy=False` en dur. L'IP réelle de l'opérateur est systématiquement exposée à cette étape, y compris sur un scan où tout le reste passe par Tor.
5. **`wpscan` bloqué sans clé API.** Sans `WPSCAN_API_TOKEN` (gratuit mais limité à 25 req/jour), toute la chaîne WordPress (énumération users/plugins, `wp_bruteforce`, puis `credential_spray` qui en dépend) est silencieusement sautée via `StepNotApplicable`.
6. **Couverture CMS étroite.** Seuls WordPress/Joomla/Drupal/SilverStripe/Moodle sont couverts (`wpscan`/`joomscan`/`droopescan`) ; Magento, Typo3, Shopify, etc. n'ont aucun step.
7. **Payloads XSS/LFI/SSTI/RCE statiques et peu nombreux.** `playwright_runner.py` : 5 payloads XSS, 6 LFI, 7 SSTI, 6 cmdi fixes, sans génération combinatoire ni contournement de WAF (juste détection de blocage).
8. **Plafonds d'URL stricts sans priorisation intelligente.** `SQLMAP_MAX_URLS=40`, `FFUF_MAX_URLS=20`, `IDOR_MAX_URLS=40`, `SSRF_MAX_URLS=15`, `OPEN_REDIRECT_MAX_URLS=40`, `AUTH_BYPASS_MAX_URLS=30` (config.py) : sur une application large, la couverture dépend uniquement de l'ordre de crawl `katana`, sans score de pertinence.
9. **Aucun test API structuré.** Pas de parsing OpenAPI/Swagger, pas de fuzzing GraphQL/gRPC dédié ; seul `webvulnscan`/`scanvulns.py` (script générique hérité) touche à cette surface.
10. **Dépendance structurelle au CLI `claude`.** `ai_triage`/`ai_deep_read`/`ai_active_verify`/`ai_report` nécessitent le binaire `claude` (abonnement opérateur) ; en son absence, ces étapes sont silencieusement sautées, sans garantie de détection des cas que ces étapes auraient autrement couverts.
11. **Faux positifs connus a2sv corrigés en aval plutôt qu'à la source.** `_correlate_ssl_findings` (`runner.py:1570-1616`) rétro-corrige les faux positifs CRIME/Anonymous Cipher du fork `a2sv` (patché Python2→3 au `sed`) au lieu de corriger l'outil lui-même.
12. **Bruteforce limité à SSH/FTP.** Confirmé par lecture de `credential_spray.py` : `hydra` n'est invoqué que pour `ssh://` et `ftp://`, et seulement si un credential WordPress a déjà été trouvé (`get_findings(..., step_id="wp_bruteforce", ...)`), malgré `hydra` installé et capable de RDP/SMB/MySQL/MSSQL/VNC.
13. **Scripts orphelins confirmés inutilisés.** `scripts/db_insert.py` et `osint.py` (shim racine re-exportant `penforge.osint.*`) sont copiés dans l'image worker (`docker/worker/Dockerfile:147`) mais **aucun import ni appel n'existe nulle part dans le code** (vérifié par `grep` global) — dette technique à nettoyer.
14. **Aucun scan mobile/IoT/firmware/reverse engineering binaire** — cohérent avec le positionnement actuel du produit (scan web/réseau applicatif distant), pas un manque à corriger sans redéfinir le scope.
15. **[RÉSOLU]** ~~Pas de test de segmentation/scan réseau étendu.~~ Un seul `nmap -sV -sC --top-ports 1000`
    en pipeline normal ; CIDR existait déjà côté `penforge metasploit-auto`, UDP n'existait nulle
    part (correction d'une affirmation erronée d'une version antérieure de ce document, qui
    citait aussi Masscan comme « déjà utilisé » — absent de tout le repo). Traité par
    `penforge net-scan` (commande autonome, cf. section 5 P2) plutôt que par une intégration au
    pipeline normal, irréalisable sans refonte majeure : `penforge scan` (CLI/web/MCP) rejette
    aujourd'hui toute IP/CIDR en entrée, et ~40 steps supposent un hôte unique résolu.

## 5. Feuille de route priorisée

### P0 — quick wins (effort faible, bénéfice direct, binaires déjà présents dans l'image worker)

| Item | Outil(s) | Accroche pipeline | Fichiers à créer/modifier (pattern à copier) | Effort |
|---|---|---|---|---|
| Étendre `credential_spray` à RDP/SMB/MySQL/MSSQL | `hydra` (déjà installé, déjà utilisé pour SSH/FTP) | Même step, déclenché par les mêmes findings `nmap` (ports RDP 3389, SMB 445, MySQL 3306, MSSQL 1433) | `src/penforge/pentest/steps/credential_spray.py` : ajouter une branche par port détecté sur le modèle des branches `ssh_open`/`ftp_open` existantes | Quick win (config/branches, pas de nouvel outil) |
| Nettoyer les scripts orphelins | — | — | Supprimer `scripts/db_insert.py`, `osint.py` (racine) et la ligne `COPY` correspondante dans `docker/worker/Dockerfile:147` (en gardant `ioc_extract.py` et `scanvulns.py`, confirmés utilisés) | Quick win |
| Rendre Metasploit routable via Tor (option) | — | `src/penforge/pentest/steps/metasploit.py:184` | Remplacer `proxy=False` en dur par une variable de config (ex. `METASPLOIT_USE_TOR`, défaut `False` pour ne pas casser le comportement actuel) | Quick win |
| Couper le tunnel OOB hors scan actif | `cloudflared` | `docker-compose.yml:163-182` | Démarrer/arrêter `wapiti-endpoint`/`cloudflared` depuis le worker au début/fin de scan (ou au minimum ajouter une authentification sur l'endpoint) plutôt que `restart: unless-stopped` permanent | Effort faible à moyen selon l'option choisie |

### P1 — effort moyen (nouveau step autonome, binaire à ajouter à l'image)

| Item | Outil(s) source | Accroche pipeline | Fichiers à créer (pattern à copier) | Effort |
|---|---|---|---|---|
| Énumération SMB/LDAP légère | CrackMapExec/NetExec (catégorie Password Attacks du catalogue, aussi utilisable en énumération) | Nouvelle dépendance dans `STEP_DEPENDENCIES["nmap"]` (`scheduler.py`), déclenchée si un port SMB (445) ou LDAP (389/636) est dans les findings `nmap` | Nouveau `src/penforge/pentest/steps/smb_enum.py` sur le patron de `nikto.py` (step simple : un binaire CLI, un fichier de sortie, parsing texte) + nouvel analyzer dans `runner.py::_STEP_ANALYZERS` | Moyen |
| Scan de conteneur/image si détecté | Trivy (déjà cité par Hacking-Tools dans Vulnerability Analysis **et** Container Security — choix naturel, pas une dépendance ad hoc) | Nouveau step après `whatweb` si une techno de type registre/image est identifiée, ou déclenché manuellement via un paramètre de scan | Nouveau `src/penforge/pentest/steps/trivy_scan.py` sur le patron de `wapiti.py` (sortie structurée à parser) | Moyen |
| Fuzzing API ciblé par spécification | Parsing OpenAPI/Swagger (pas d'outil dédié dans le catalogue Hacking-Tools pour cette tâche précise — logique interne, en s'appuyant sur `ffuf`/`sqlmap` existants une fois les endpoints extraits) | Après `katana` (qui peut déjà avoir crawlé un `/swagger.json` ou `/openapi.json`) | Nouveau `src/penforge/pentest/steps/api_spec_scan.py` : parse la spec puis réutilise les steps `ffuf`/`sqlmap` existants sur les endpoints identifiés plutôt que dupliquer leur logique | Moyen |

### P2 — refonte/architecture (changement de comportement par défaut, à valider séparément)

| Item | Description | Effort |
|---|---|---|
| Payloads XSS/LFI/RCE dynamiques | Remplacer les listes statiques de `playwright_runner.py` par une génération combinatoire ou l'intégration de XSStrike (cité par le catalogue) pour les contournements WAF | Refonte |
| Priorisation intelligente des URLs avant plafonnement | Scorer les URLs crawlées par `katana` (paramètres, profondeur, mots-clés sensibles) avant d'appliquer les plafonds `*_MAX_URLS`, plutôt que de prendre les N premières dans l'ordre de crawl | Refonte modérée |
| Scan réseau étendu en pipeline normal | ~~Intégrer la capacité CIDR/UDP déjà existante côté `metasploit-auto` dans le flux `penforge scan` standard (phase 1)~~ — **[FAIT, scope revu]** irréalisable tel qu'énoncé (`penforge scan` rejette toute IP/CIDR, ~40 steps supposent un hôte unique) : implémenté comme commande autonome `penforge net-scan` (nmap CIDR + UDP optionnel, garde-fous `NET_SCAN_MAX_HOSTS`/`--confirm-public-range`), sans jamais déclencher le pipeline web | Refonte |

**Chaque item ci-dessus reste une proposition : conformément aux règles du projet, aucune implémentation ne doit démarrer sans un plan dédié et validé séparément pour l'item choisi.**

## 6. Conclusion

PenForge couvre déjà, avec un niveau d'orchestration et de vérification qu'aucun outil individuel du catalogue Hacking-Tools n'offre, l'essentiel des catégories pertinentes pour un scan de domaine/host distant : information gathering, OSINT, analyse de vulnérabilités web, web application analysis, et une partie de password attacks/exploitation. Les 994 entrées du catalogue couvrent en grande majorité des surfaces hors du modèle de menace actuel de PenForge (wireless, télécom, satellite, mobile, binaire, social engineering de masse) et ne constituent pas des lacunes à combler sans redéfinir le produit.

La vraie opportunité d'amélioration identifiée dans ce document est d'élargir le **scope réseau/interne (AD, SMB, LDAP)** et **cloud/conteneurs**, qui sont des surfaces réalistes en pentest externe (un contrôleur de domaine ou un registre de conteneurs mal exposés arrivent), tout en corrigeant les quelques choix risqués déjà présents (infra OOB exposée en permanence, Metasploit toujours hors Tor) — sans jamais perdre la discipline d'orchestration et de vérification active qui est l'avantage réel de PenForge face à une simple collection d'outils.
