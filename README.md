# PenForge

Orchestrateur de pentest automatisé. Il enchaîne une soixantaine d'étapes (une étape = un outil ou un
contrôle) sur une même cible, stocke chaque résultat dans PostgreSQL et l'affiche dans une interface web.

Le conteneur `pentest` est construit sur **Arch Linux** (dépôts officiels et AUR, outils de BlackArch
inclus). L'ancienne image Parrot OS n'est plus utilisée.

## Prérequis

| Élément | Obligatoire | Rôle |
|---|---|---|
| Docker + Docker Compose v2 | Oui | Exécution de toute la stack (`db`, `redis`, `pentest`, `web`) |
| Machine d'environ 8 cœurs / 8 Go de RAM | Recommandé | Dimensionnement par défaut de `env.exemple` |
| **Caido** (sur l'hôte) | Oui | Proxy HTTP et historique de trafic : workflows actifs et passifs, navigation Playwright, envoi des findings |
| **Claude Code, abonnement Max** | Oui | Étapes IA (triage, rapport de synthèse, investigation) via le CLI `claude` et `claude setup-token` |

Caido et Claude Code tournent **sur l'hôte**, pas dans les conteneurs. Le conteneur `pentest` les atteint
via `host.docker.internal`.

Sans Caido ou sans abonnement Claude Code, le scan se lance quand même : seules les étapes qui en
dépendent échouent ou sont sautées, sans bloquer le reste du pipeline. Ces deux prérequis sont
cependant nécessaires pour utiliser PenForge dans son fonctionnement complet.

## Modules

**Reconnaissance et OSINT** : nmap, whois, theHarvester, Metagoofil, subfinder, httpx, domain OSINT,
détection de spec API (OpenAPI/Swagger), katana, CeWL, LeakCheck (fuites publiques).

**Analyse web** : Nuclei, Vigolium (scan natif et scan de l'historique Caido), Wapiti, Nikto, WhatWeb,
Wafw00f, ffuf, dirsearch, dirb, sqlmap, XSSZypheron, analyse des en-têtes HTTP et du CORS, sondage des
fichiers de sauvegarde, sondages playwright (DOM XSS, LFI, RCE/SSTI, navigation utilisateur).

**Contrôles ciblés** : IDOR, SSRF (confirmation OOB), contournement de contrôle d'accès, redirection
ouverte, WebVulnHunter (scan actif).

**CMS** : WPScan (et brute-force), Joomscan, droopescan (Drupal, SilverStripe, Moodle).

**Services et TLS** : nmap NSE sur les services, brute-force par défaut (SSH, FTP, MySQL), NetExec
(SMB/LDAP anonyme), SSLScan, SSLyze, A2SV, Trivy (conteneurs et registres exposés), TruffleHog et gitleaks
(secrets dans le trafic et dans les dépôts `.git` exposés), searchsploit.

**Caido** : workflows `penforge-*` passifs (secrets, en-têtes manquants, traces d'erreur, IP internes) et
actifs (Host alternatif, CORS réfléchi, redirection ouverte, TRACE/OPTIONS), rejoués sur les URLs du scan.

**IA (Claude Code)** : triage des findings, rapport de synthèse, investigation approfondie et vérification
active des candidats.

**Modes à part** : `metasploit-auto` (matching ciblé, lab uniquement) et `net-scan` (sweep réseau CIDR).

## Installation

### 1. Préparer l'hôte

**Caido** : installer Caido, créer un Personal Access Token (PAT) dans ses paramètres, et noter le port
de son API GraphQL (`http://localhost:<port>/graphql`).

**Claude Code** : avec un compte **Max**, générer un jeton longue durée :

```bash
claude setup-token
```

Copier le jeton affiché : il sera utilisé comme `CLAUDE_CODE_OAUTH_TOKEN`.

**Certificat du service web** : le service web est servi en HTTPS. Placer un certificat et sa clé dans
`certs/` :

```bash
mkdir -p certs
# certs/cert.pem et certs/key.pem (certificat auto-signé ou émis par votre CA)
```

### 2. Configurer `.env`

```bash
cp env.exemple .env
```

Renseigner au minimum :

| Variable | Valeur |
|---|---|
| `WEB_PASSWORD` | Mot de passe de l'interface web |
| `PENTEST_MCP_TOKEN` | `openssl rand -hex 32` |
| `PGPASSWORD`, `PGUSER`, `PGDATABASE` | Accès PostgreSQL |
| `REDIS_PASSWORD` | Mot de passe Redis |
| `PENTEST_UID`, `PENTEST_GID` | Votre UID/GID (`id -u`, `id -g`) |
| `DOCKER_GID` | GID du groupe docker de l'hôte : `getent group docker \| cut -d: -f3` |
| `CAIDO_ENABLED` | `1` |
| `CAIDO_GRAPHQL_URL` | `http://host.docker.internal:<port Caido>` |
| `CAIDO_PAT` | Le PAT créé dans Caido |
| `CAIDO_PROXY_URL` | `http://<IP passerelle Docker>:<port proxy Caido>` (étape `playwright_browse`) |
| `CLAUDE_CODE_OAUTH_TOKEN` | Le jeton produit par `claude setup-token` |

Les clés API OSINT (Shodan, Hunter, HIBP, etc.) et `WPSCAN_API_TOKEN` sont optionnelles : leurs requêtes
sont simplement sautées si elles sont absentes.

Le mot de passe PostgreSQL par défaut ne doit pas être gardé hors d'une machine locale.

### 3. Démarrer la stack

```bash
docker compose up -d --build
```

Services lancés : `db` (PostgreSQL), `redis`, `pentest` (worker Celery et serveur MCP sur
`127.0.0.1:8766`), `web` (interface sur `https://localhost:8080`).

Le conteneur `pentest` est aussi rattaché au réseau `lab` (172.20.0.0/16), ce qui permet d'atteindre les
cibles de laboratoire.

## Utilisation

Lancer un scan sur un domaine ou une URL :

```bash
docker compose exec pentest penforge scan -d example.com
docker compose exec pentest penforge scan -d https://example.com/app/1/
```

Lancer plusieurs cibles depuis un fichier (une par ligne) :

```bash
docker compose exec pentest penforge scan -f cibles.txt
```

Exclure des étapes (répétable) ou désactiver l'étape Metasploit de fin de scan :

```bash
docker compose exec pentest penforge scan -d example.com --exclude nikto --exclude wapiti
docker compose exec pentest penforge scan -d example.com --no-msf
```

Autres commandes :

| Commande | Effet |
|---|---|
| `penforge resume <scan_id>` | Reprend un scan interrompu |
| `penforge report --scan-id <id> [--output fichier.md]` | Exporte le rapport Markdown d'un scan |
| `penforge ai-report --scan-id <id>` | Régénère le rapport de synthèse IA d'un scan clos |
| `penforge caido-workflows` | Installe ou met à jour les workflows `penforge-*` dans Caido |
| `penforge net-scan <CIDR> [--udp] [--confirm-public-range]` | Scan réseau autonome (voir plus bas) |
| `penforge metasploit-auto <cible>` | Matching Metasploit ciblé (voir plus bas) |

Chaque résultat est écrit en base dès qu'il est terminé et apparaît sur `https://localhost:8080`
sans relancer le scan.

## Caido

PenForge envoie chaque finding positif dans Caido, rattaché à une requête. Il crée aussi un scope
`penforge-<domaine>` et une collection de replay pour chaque domaine. Le mode navigation Playwright visite aussi les URLs les plus pertinentes du crawl katana
(`PLAYWRIGHT_BROWSE_MAX_URLS`, défaut 200) à travers le proxy Caido : elles entrent dans l'historique avec leur réponse.

Installer les workflows PenForge une fois :

```bash
docker compose exec pentest penforge caido-workflows
```

Pour analyser l'historique Caido d'un domaine avec Vigolium (le bridge du plugin caido-vigolium n'accepte
que la boucle locale, le script tourne donc sur l'hôte) :

```bash
scripts/caido_vigolium_import.sh example.com
```

Le fichier produit `caido-vigolium/example.com.sqlite` est lu par l'étape `vigolium_caido`.

## Claude Code

Les étapes IA appellent le CLI `claude` en mode non interactif (`claude -p`) avec le jeton
`CLAUDE_CODE_OAUTH_TOKEN`. Elles consomment l'abonnement Claude Code de l'opérateur, pas une clé API
facturée à l'usage.

Le jeton `setup-token` est délivré pour l'inférence uniquement, avec un abonnement Pro, Max, Team ou
Enterprise. Si une étape IA échoue en `401` ou ne trouve pas le modèle attendu, vérifier l'état du
jeton (le régénérer avec `claude setup-token`) avant de relancer.

Régénérer le rapport de synthèse d'un scan clos :

```bash
docker compose exec pentest penforge ai-report --scan-id 42
```

## Rapports

Les rapports sont écrits dans le volume `pentest-reports`, sous `/reports/scans/<scan_id>/` dans le
conteneur `pentest` :

```bash
docker volume inspect pentest-reports
```

Le champ `Mountpoint` donne leur emplacement sur l'hôte.

## Mode `metasploit-auto` (lab local uniquement)

`db_nmap` remplit la base Metasploit, puis un script msfconsole cherche les modules d'exploit qui
correspondent aux couples technologie/version identifiés par whatweb. Chaque module candidat est vérifié
avec son `check`, et seuls ceux que ce check juge vulnérables, probables ou détectés sont lancés.

Ce mode se connecte **directement** à la cible, sans Tor. Il est prévu pour un lab isolé et volontairement
vulnérable, jamais pour une cible distante.

```bash
docker compose exec pentest penforge metasploit-auto 172.20.0.0/24 --no-launch
docker compose exec pentest penforge metasploit-auto 172.20.0.0/24 --min-rank great --ports 1-1000
```

En fin de scan normal, l'étape Metasploit s'exécute aussi sur **toute** cible, sauf avec `--no-msf`.
Sur une cible distante, elle expose l'IP réelle du scanner et lance réellement les modules jugés
vulnérables. Utiliser `--no-msf` hors lab.

Le paquet `metasploit` fait environ 2 Go. Pour construire le worker sans Metasploit, mettre
`WITH_METASPLOIT=0` dans `.env`.

## Lab vulnérable

Le lab (Juice Shop, DVWA, VAmPI, WebGoat, Mutillidae, derrière Traefik) se démarre avec la stack :

```bash
docker compose --profile lab up -d
# ou
cd vuln-lab && ./lab.sh up
```

## Mode `net-scan` (plage réseau)

Scan nmap d'une plage CIDR entière, hors pipeline normal : aucun outil web n'est déclenché, car ils
supposent une cible unique.

```bash
docker compose exec pentest penforge net-scan 192.168.1.0/24
docker compose exec pentest penforge net-scan 192.168.1.0/24 --udp
docker compose exec pentest penforge net-scan 203.0.113.0/24 --confirm-public-range
```

`--confirm-public-range` est requis pour toute plage non locale ou privée. C'est une confirmation
explicite, pas une vérification de périmètre : vous êtes responsable de la plage scannée. La taille est
plafonnée par `NET_SCAN_MAX_HOSTS` (défaut 1024, soit un /22).

## Infrastructure OOB (SSRF et XXE)

Les étapes `ssrf` et `wapiti` ont besoin d'un endpoint de callback accessible depuis Internet. Le service
`web` crée à la demande `wapiti-endpoint` et `cloudflared` (tunnel public `trycloudflare.com`, sans
authentification) quand une étape en a besoin, puis les arrête après `OOB_IDLE_STOP_S` secondes sans scan.

Démarrage manuel avant un engagement, et arrêt à la fin :

```bash
docker compose --profile oob up -d
docker compose --profile oob down
```

Si le démarrage échoue, les étapes concernées sont sautées sans bloquer le scan.

## Serveur MCP (Claude Code)

Le serveur `pentest-mcp` expose les scans, les rapports et des actions de contrôle à Claude Code. Il écoute
sur `127.0.0.1:8766` et exige le jeton `PENTEST_MCP_TOKEN` :

```bash
claude mcp add --transport http pentest-mcp http://127.0.0.1:8766/mcp \
  --header "Authorization: Bearer <PENTEST_MCP_TOKEN>"
```

## Avertissement légal

L'utilisation de cet outil contre des cibles sans accord mutuel préalable est illégale. L'utilisateur final
est responsable du respect des lois applicables. Les développeurs déclinent toute responsabilité en cas de
mauvais usage ou de dommage. À utiliser à des fins pédagogiques et sur des systèmes dont vous avez
l'autorisation.
