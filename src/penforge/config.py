import os
import re

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$")

# Binaires et wordlists
XSSZYPHERON_BIN = os.environ.get("XSSZYPHERON_BIN", "/src/XSSZypheron/XSSZypheron")
A2SV_BIN = os.environ.get("A2SV_BIN", "/src/a2sv/a2sv.py")
FFUF_WORDLIST = os.environ.get("FFUF_WORDLIST", "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt")
FFUF_DIR_WORDLIST = os.environ.get("FFUF_DIR_WORDLIST", "/usr/share/seclists/Discovery/Web-Content/common.txt")
FFUF_THREADS = int(os.environ.get("FFUF_THREADS", "10"))
FFUF_RATE = int(os.environ.get("FFUF_RATE", "20"))
WP_BRUTEFORCE_WORDLIST = os.environ.get(
    "WP_BRUTEFORCE_WORDLIST",
    "/usr/share/seclists/Passwords/Common-Credentials/500-worst-passwords.txt",
)
# service_bruteforce : brute-force d'identifiants sur les services réseau exposés détectés par nmap.
# Listes combinées user:password de SecLists (format -C de hydra), ciblées sur les identifiants par
# défaut/faibles réellement observés dans la nature plutôt qu'une wordlist massive type rockyou :
# haut rendement, lancement rapide, bruit limité (-f stoppe au premier succès). Service absent de
# ce mapping = pas de brute-force pour ce service.
SERVICE_BRUTEFORCE_COMBOS = {
    "ssh":   os.environ.get("SSH_BRUTEFORCE_COMBOS",   "/usr/share/seclists/Passwords/Default-Credentials/ssh-betterdefaultpasslist.txt"),
    "ftp":   os.environ.get("FTP_BRUTEFORCE_COMBOS",   "/usr/share/seclists/Passwords/Default-Credentials/ftp-betterdefaultpasslist.txt"),
    "mysql": os.environ.get("MYSQL_BRUTEFORCE_COMBOS", "/usr/share/seclists/Passwords/Default-Credentials/mysql-betterdefaultpasslist.txt"),
}
NUCLEI_TEMPLATES_DIR = os.environ.get("NUCLEI_TEMPLATES_DIR", "/opt/nuclei-templates")

# Limites de crawl
FFUF_MAX_URLS = int(os.environ.get("FFUF_MAX_URLS", "20"))
SQLMAP_MAX_URLS = int(os.environ.get("SQLMAP_MAX_URLS", "40"))
TRUFFLEHOG_MAX_URLS = int(os.environ.get("TRUFFLEHOG_MAX_URLS", "50"))
SPLOITCTL_MAX_TERMS = int(os.environ.get("SPLOITCTL_MAX_TERMS", "1000"))
# dirsearch scanne chaque cible vivante en séquence dans le budget STEP_TIMEOUT partagé
# par toutes les étapes : au-delà de ce nombre de cibles, le cumul dépasse le timeout
# avant la fin (process tué par Celery sans rapport exploitable sur les derniers hôtes).
DIRSEARCH_MAX_TARGETS = int(os.environ.get("DIRSEARCH_MAX_TARGETS", "5"))
# nikto tournait en séquence sur chaque sous-domaine vivant (jusqu'à --maxtime par cible) :
# jusqu'à plusieurs heures sur un scan à de nombreux sous-domaines. Même plafond que dirsearch
# ci-dessus, et parallélisation (cf. steps/nikto.py) pour ne pas cumuler les --maxtime en série.
NIKTO_MAX_TARGETS = int(os.environ.get("NIKTO_MAX_TARGETS", "5"))
NIKTO_CONCURRENCY = int(os.environ.get("NIKTO_CONCURRENCY", "5"))
# dirb (ffuf) : même traitement que nikto. La récursion ffuf (-recursion) empile des branches de
# fuzzing sans fin sur un gros wordlist ; -maxtime borne chaque run et -maxtime-job chaque branche
# de récursion. Plafond de cibles + parallélisation (cf. steps/dirb.py) pour que l'étape entière
# reste ~DIRB_MAXTIME au lieu de consommer tout le STEP_TIMEOUT.
DIRB_MAX_TARGETS = int(os.environ.get("DIRB_MAX_TARGETS", "5"))
DIRB_CONCURRENCY = int(os.environ.get("DIRB_CONCURRENCY", "5"))
DIRB_MAXTIME = int(os.environ.get("DIRB_MAXTIME", "600"))
DIRB_MAXTIME_JOB = int(os.environ.get("DIRB_MAXTIME_JOB", "180"))
# backup_scan sondait chaque (chemin x schéma) en séquence (~360 probes curl) : parallélisé avec le
# même ordre de grandeur de workers que nuclei.py (steps/nuclei.py::_targets()).
BACKUP_SCAN_CONCURRENCY = int(os.environ.get("BACKUP_SCAN_CONCURRENCY", "20"))
OPEN_REDIRECT_MAX_URLS = int(os.environ.get("OPEN_REDIRECT_MAX_URLS", "40"))
IDOR_MAX_URLS = int(os.environ.get("IDOR_MAX_URLS", "40"))
# container_scan (Trivy) télécharge l'image complète avant analyse : coûteux en bande passante et
# en temps, contrairement aux plafonds *_MAX_URLS ci-dessus qui ne visent que des requêtes HTTP
# légères. Plafond volontairement bas.
CONTAINER_SCAN_MAX_IMAGES = int(os.environ.get("CONTAINER_SCAN_MAX_IMAGES", "5"))
# Ne garder que les CVE les plus pertinentes (CRITICAL/HIGH) par image, pour éviter des centaines
# de findings sur une image mal maintenue.
CONTAINER_SCAN_MAX_CVES_PER_IMAGE = int(os.environ.get("CONTAINER_SCAN_MAX_CVES_PER_IMAGE", "20"))
# Une spécification OpenAPI/Swagger volumineuse peut déclarer des centaines de chemins : les
# plafonds *_MAX_URLS déjà existants (FFUF_MAX_URLS, SQLMAP_MAX_URLS...) bornent le test réel en
# aval, mais ce plafond évite de gonfler crawl-urls.txt lui-même de façon excessive.
API_SPEC_SCAN_MAX_ENDPOINTS = int(os.environ.get("API_SPEC_SCAN_MAX_ENDPOINTS", "200"))
# net-scan (CLI autonome, hors pipeline normal) : garde-fou de scope principal. Refuse toute plage
# plus grande qu'un /22, pour qu'une plage tapée par erreur (ou un /8) ne lance pas un scan massif
# incontrôlé.
NET_SCAN_MAX_HOSTS = int(os.environ.get("NET_SCAN_MAX_HOSTS", "1024"))
# Réduit par rapport aux 1000 ports du pipeline normal (steps/nmap.py) : multiplié par le nombre
# d'hôtes de la plage, le coût total croît vite.
NET_SCAN_TCP_TOP_PORTS = int(os.environ.get("NET_SCAN_TCP_TOP_PORTS", "100"))
# L'UDP est intrinsèquement plus lent par port scanné que le TCP (timeouts d'absence de réponse).
NET_SCAN_UDP_TOP_PORTS = int(os.environ.get("NET_SCAN_UDP_TOP_PORTS", "50"))
# Segments de chemin juste avant un id numérique qui signalent une pagination/liste publique
# (ex. /search/x/page/17) plutôt qu'une ressource individuelle possédée par un compte : exclus
# de la détection IDOR par segment de chemin (cf. steps/idor.py::_is_pagination_segment).
IDOR_PAGINATION_SEGMENTS = frozenset(
    s.strip().lower() for s in os.environ.get(
        "IDOR_PAGINATION_SEGMENTS", "page,p,pg,offset,start,limit,skip,results,index,rows,items,row"
    ).split(",") if s.strip()
)
AUTH_BYPASS_MAX_URLS = int(os.environ.get("AUTH_BYPASS_MAX_URLS", "30"))
SSRF_MAX_URLS = int(os.environ.get("SSRF_MAX_URLS", "15"))
# Délai laissé à la cible pour émettre sa requête sortante vers le endpoint OOB avant de
# relire les callbacks reçus (cf. steps/ssrf.py). Une SSRF aveugle peut être traitée de
# façon asynchrone côté serveur (queue, webhook différé) : ce délai reste volontairement
# court pour ne pas bloquer le pipeline, au prix de rater les SSRF très différées.
SSRF_CALLBACK_WAIT = int(os.environ.get("SSRF_CALLBACK_WAIT", "20"))
# Creusement IA (cf. pentest/steps/ai_investigate.py) : le prompt est passé en argument de la CLI
# claude, limité à 128 Kio par argument côté noyau Linux : budgets en octets, bien en dessous.
AI_DEEP_READ_MAX_BYTES = int(os.environ.get("AI_DEEP_READ_MAX_BYTES", "90000"))
# Nombre de candidats vérifiés activement par lot, et requêtes GET par candidat.
AI_VERIFY_MAX_CANDIDATES = int(os.environ.get("AI_VERIFY_MAX_CANDIDATES", "15"))
AI_VERIFY_MAX_REQUESTS = int(os.environ.get("AI_VERIFY_MAX_REQUESTS", "4"))
# step_ai_active_verify boucle sur plusieurs lots de AI_VERIFY_MAX_CANDIDATES tant qu'il reste du
# temps dans ce budget (en secondes) : avant, un seul lot de 15 tournait par scan, laissant les
# candidats au-delà indéfiniment à 'candidate' sur un scan à plusieurs centaines de findings.
# Volontairement sous STEP_TIMEOUT pour laisser une marge au reste du step (écriture du rapport).
AI_VERIFY_TIME_BUDGET = int(os.environ.get("AI_VERIFY_TIME_BUDGET", "2700"))
# Rapport de synthèse IA (cf. pentest/steps/ai_report.py), généré automatiquement en fin de scan
# dans finalize_scan : délai alloué à l'appel CLI claude, et nombre maximum de findings transmis
# dans le prompt (au-delà, les moins sévères sont tronqués).
AI_REPORT_TIMEOUT = int(os.environ.get("AI_REPORT_TIMEOUT", "300"))
AI_REPORT_MAX_FINDINGS = int(os.environ.get("AI_REPORT_MAX_FINDINGS", "200"))
# Triage IA (cf. pentest/steps/ai_triage.py) : même contrainte de 128 Kio par argument CLI que
# ai_deep_read/ai_report ci-dessus. Sans ce plafond, un scan dont un step bruyant (ex. webvulnscan)
# produit plusieurs milliers de findings à confidence >= 70 dépasse la limite argv du noyau et
# `claude -p <prompt>` échoue avec OSError [Errno 7] Argument list too long.
AI_TRIAGE_MAX_FINDINGS = int(os.environ.get("AI_TRIAGE_MAX_FINDINGS", "200"))

# Credentials HTTP optionnels pour le backup scanner
BACKUP_HTTP_USER = os.environ.get("BACKUP_HTTP_USER", "")
BACKUP_HTTP_PASS = os.environ.get("BACKUP_HTTP_PASS", "")
BACKUP_MIN_SIZE = int(os.environ.get("BACKUP_MIN_SIZE", "1024"))

# Tor / concurrence
TOR_BASE_PORT = int(os.environ.get("TOR_BASE_PORT", "9050"))
TOR_BOOTSTRAP_TIMEOUT = int(os.environ.get("TOR_BOOTSTRAP_TIMEOUT", "180"))
TOR_CONTROL_PORT_OFFSET = int(os.environ.get("TOR_CONTROL_PORT_OFFSET", "100"))
TOR_NEWNYM_COOLDOWN = int(os.environ.get("TOR_NEWNYM_COOLDOWN", "10"))
SCAN_WORKERS = int(os.environ.get("SCAN_WORKERS", "4"))
MAX_CONCURRENT_TASKS_PER_DOMAIN = int(os.environ.get("MAX_CONCURRENT_TASKS_PER_DOMAIN", "2"))
MAX_CONCURRENT_DOMAINS = int(os.environ.get("MAX_CONCURRENT_DOMAINS", "2"))

# Stockage
SCANS_ROOT = os.environ.get("SCANS_ROOT", "/reports/scans")
OSINT_ROOT = os.environ.get("OSINT_ROOT", "/osint")

# Exécution des étapes
LOG_FLUSH_INTERVAL = 1
LOG_BATCH_SIZE = 100
STEP_TIMEOUT = int(os.environ.get("STEP_TIMEOUT", "3000"))
STEP_KILL_GRACE = 10
# Marge entre le hard time_limit Celery et (soft_time_limit + STEP_KILL_GRACE) : sans elle, les
# deux délais coïncident et Celery peut tuer tout le process worker avant que kill_current_proc()
# ait fini d'arrêter l'outil et que l'étape écrive son statut final en base (ligne bloquée en
# RUNNING, cf. worker/tasks.py).
STEP_HARD_LIMIT_MARGIN = int(os.environ.get("STEP_HARD_LIMIT_MARGIN", "30"))
# webvulnscan (scripts/scanvulns.py) teste de nombreux paramètres/chemins par cible et a dépassé le
# STEP_TIMEOUT partagé (3000s) dans plusieurs scans réels avant même de terminer (cf.
# worker/tasks.py::STEP_TIMEOUT_OVERRIDES) : budget dédié, plus large que celui des autres étapes.
WEBVULNSCAN_STEP_TIMEOUT = int(os.environ.get("WEBVULNSCAN_STEP_TIMEOUT", "5400"))
# wapiti dépasse aussi le STEP_TIMEOUT partagé en conditions réelles (observé en prod sur un scan
# de test, un seul schéma http/https scanné — cf. steps/wapiti.py::http_redirects_to_https) malgré
# son --max-scan-time interne de 1800s, qui n'est pas toujours respecté strictement par l'outil.
WAPITI_STEP_TIMEOUT = int(os.environ.get("WAPITI_STEP_TIMEOUT", "4500"))
# Workflows Caido actifs : un GET/OPTIONS/TRACE par workflow et par URL, puis attente de la fin des tâches.
CAIDO_WORKFLOWS_STEP_TIMEOUT = int(os.environ.get("CAIDO_WORKFLOWS_STEP_TIMEOUT", "1800"))
# Nombre maximal d'URLs du scan testées par les workflows actifs (les plus pertinentes d'abord).
CAIDO_WORKFLOWS_MAX_URLS = int(os.environ.get("CAIDO_WORKFLOWS_MAX_URLS", "30"))
# container_scan (Trivy) télécharge puis analyse jusqu'à CONTAINER_SCAN_MAX_IMAGES images : budget
# dédié anticipé dès la conception (pas encore observé en conditions réelles, contrairement à
# webvulnscan/wapiti ci-dessus), par prudence face au téléchargement d'images potentiellement
# volumineuses.
CONTAINER_SCAN_STEP_TIMEOUT = int(os.environ.get("CONTAINER_SCAN_STEP_TIMEOUT", "3600"))
# Ligne de battement de cœur injectée dans les logs quand l'outil ne produit aucune sortie
# pendant ce délai (process vivant mais silencieux : évite la confusion avec un plantage).
STEP_HEARTBEAT_INTERVAL = int(os.environ.get("STEP_HEARTBEAT_INTERVAL", "20"))
OSINT_TIMEOUT = int(os.environ.get("OSINT_TIMEOUT", "4200"))

# Metasploit
MSF_MAX_TERMS = int(os.environ.get("MSF_MAX_TERMS", "40"))
MSF_MAX_MODULES_PER_TERM = int(os.environ.get("MSF_MAX_MODULES_PER_TERM", "5"))
# Par défaut, msfconsole tourne toujours en direct (pas de routage Tor), même si le reste du scan
# passe par Tor : beaucoup de modules ouvrent des connexions (ex. reverse shell) incompatibles avec
# proxychains. Mettre à "true" accepte ce compromis pour router msfconsole via Tor comme les autres
# steps.
METASPLOIT_USE_TOR = os.environ.get("METASPLOIT_USE_TOR", "false").strip().lower() in ("1", "true", "yes")
# Préfixes du nom de module (champ Name) qui désignent bien le produit détecté par whatweb. Sans cela,
# « Apache » ramène des modules de produits tiers (RocketMQ, Roller, Struts, Solr...). Un produit absent
# de ce mapping utilise son propre nom suivi d'un espace (ex. « nginx » -> « nginx »).
MSF_PRODUCT_PREFIXES = {
    "apache": ["apache http", "apache mod_", "apache httpd"],
}

# Celery
CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "redis://redis:6379/0")
CELERY_RESULT_BACKEND = os.environ.get("CELERY_RESULT_BACKEND", "redis://redis:6379/1")

# Web
WEB_USER = os.environ.get("WEB_USER", "admin")
WEB_PASSWORD = os.environ.get("WEB_PASSWORD", "")

# Wapiti endpoint
WAPITI_ENDPOINT_IP = os.environ.get("WAPITI_ENDPOINT_IP", "")
# Démarrage à la volée de l'infra OOB (wapiti-endpoint + cloudflared). Le worker n'a pas le socket
# Docker : il publie une demande sur cette clé Redis, le service web (qui a le socket) crée les
# conteneurs, puis le worker attend que le tunnel soit joignable jusqu'à ce délai. Généreux car le
# tout premier démarrage inclut le build de l'image wapiti-endpoint ; les suivants prennent ~15-25 s.
OOB_START_KEY = "penforge:oob_start"
OOB_START_TIMEOUT = int(os.environ.get("OOB_START_TIMEOUT", "120"))
# Arrêt auto de l'infra OOB : délai d'inactivité (aucun scan actif) après lequel le service web
# stoppe cloudflared + wapiti-endpoint, fermant le tunnel public. Les conteneurs sont stoppés (pas
# supprimés) : le prochain step OOB les relance instantanément.
OOB_IDLE_STOP_S = int(os.environ.get("OOB_IDLE_STOP_S", "120"))

# SauceNAO (optionnel — 200 req/jour avec un compte gratuit)
SAUCENAO_API_KEY = os.environ.get("SAUCENAO_API_KEY", "")

# WPScan (optionnel — https://wpscan.com/register, 25 req/jour avec un compte gratuit).
# Sans token, l'énumération des vulnérabilités plugins/thèmes (--enumerate vp,vt) échoue
# systématiquement ("API token is required") mais le reste du scan continue normalement.
WPSCAN_API_TOKEN = os.environ.get("WPSCAN_API_TOKEN", "")

# webvulnscan (scripts/scanvulns.py, copié dans l'image worker — cf. docker/worker/Dockerfile) :
# scanner de vulnérabilités web actif, conservé comme script à part entière (ses modules
# dupliquent volontairement des steps déjà présents : nuclei, nikto, wpscan, wapiti, sqlmap,
# metasploit, idor, playwright DOM XSS). Invoqué via pentest.runner.run() comme tout autre step,
# sous le port Tor loué pour l'étape (proxy=True par défaut).
WEBVULNSCAN_SCRIPT = os.environ.get("WEBVULNSCAN_SCRIPT", "/src/scanvulns.py")
WEBVULNSCAN_THREADS = int(os.environ.get("WEBVULNSCAN_THREADS", "30"))
WEBVULNSCAN_RATE = int(os.environ.get("WEBVULNSCAN_RATE", "0"))
# Clés API optionnelles du module OSINT (mod_breach) de scanvulns.py — vide = sous-requêtes
# correspondantes simplement sautées par le script, rien de cassé.
HIBP_API_KEY = os.environ.get("HIBP_API_KEY", "")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
DEHASHED_EMAIL = os.environ.get("DEHASHED_EMAIL", "")
DEHASHED_API_KEY = os.environ.get("DEHASHED_API_KEY", "")
GOOGLE_CSE_API_KEY = os.environ.get("GOOGLE_CSE_API_KEY", "")
GOOGLE_CSE_CX = os.environ.get("GOOGLE_CSE_CX", "")
BING_API_KEY = os.environ.get("BING_API_KEY", "")
INTELX_API_KEY = os.environ.get("INTELX_API_KEY", "")
HUNTER_API_KEY = os.environ.get("HUNTER_API_KEY", "")
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY", "")
RAPIDAPI_KEY = os.environ.get("RAPIDAPI_KEY", "")

# vigolium : délai maximum pour 'vigolium doctor --fix' (nuclei, chrome, runtimes
# agentiques), lancé une fois au démarrage du worker (~/.vigolium n'est pas persisté
# entre redémarrages du conteneur, donc ce setup redevient nécessaire à chaque boot).
VIGOLIUM_DOCTOR_TIMEOUT = int(os.environ.get("VIGOLIUM_DOCTOR_TIMEOUT", "900"))

# vigolium : si un `vigolium server` répond sur cette URL (défaut : son port REST par
# défaut), les steps vigolium/vigolium_caido lui poussent leurs cibles au lieu de scanner
# localement (le scan tourne alors côté serveur, --scan-on-receive requis dessus).
# host.docker.internal, pas 127.0.0.1 : le serveur tourne sur l'hôte (comme Caido), pas
# dans le conteneur pentest — 127.0.0.1 y désignerait sa propre loopback, jamais celle
# de l'hôte (cf. extra_hosts: host.docker.internal:host-gateway dans docker-compose.yml).
VIGOLIUM_SERVER_URL = os.environ.get("VIGOLIUM_SERVER_URL", "http://host.docker.internal:9002")
VIGOLIUM_API_KEY = os.environ.get("VIGOLIUM_API_KEY", "")

# Caido (envoi des findings de tous les outils, optionnel)
CAIDO_ENABLED = os.environ.get("CAIDO_ENABLED", "") not in ("", "0", "false")
CAIDO_GRAPHQL_URL = os.environ.get("CAIDO_GRAPHQL_URL", "")
CAIDO_PAT = os.environ.get("CAIDO_PAT", "")
# Proxy HTTP Caido (ex. http://172.18.0.1:8081) : route le trafic des navigations Playwright
# (step playwright_browse). Vide = step non applicable.
CAIDO_PROXY_URL = os.environ.get("CAIDO_PROXY_URL", "")
# Nombre maximal d'URLs du crawl katana visitées par le navigateur via le proxy Caido (mode browse).
PLAYWRIGHT_BROWSE_MAX_URLS = int(os.environ.get("PLAYWRIGHT_BROWSE_MAX_URLS", "200"))

