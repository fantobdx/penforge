"""Démarrage à la volée de l'infra OOB (wapiti-endpoint + cloudflared).

Le worker pentest n'a pas accès au socket Docker : quand un step (ssrf, wapiti) a besoin du tunnel
OOB et le trouve absent, il publie une demande sur Redis (config.OOB_START_KEY). Ce module tourne
dans le service web (seul à monter le socket Docker) : il consomme ces demandes et crée les deux
conteneurs via le SDK Docker, de façon idempotente. L'image wapiti-endpoint est construite à partir
de son Dockerfile existant (contexte monté en /app/wapiti-endpoint), sans redéfinir l'image ici."""

import logging
import socket
import threading
import time

try:
    import docker as docker_sdk
except ImportError:
    docker_sdk = None

import psycopg2
import redis

from penforge import config

log = logging.getLogger(__name__)

_WAPITI_IMAGE = "penforge-wapiti-endpoint:latest"
_WAPITI_CONTEXT = "/app/wapiti-endpoint"
_CLOUDFLARED_IMAGE = "cloudflare/cloudflared:latest"
_CLOUDFLARED_CMD = "tunnel --url http://wapiti-endpoint:80 --metrics 0.0.0.0:2000"
_WAPITI_LAB_IP = "172.20.0.5"
# Conteneurs créés par le démarrage à la volée (noms exacts) : seuls ceux-ci sont stoppés par le
# teardown auto, un démarrage manuel via `docker compose --profile oob up` n'est pas touché.
_OOB_SERVICES = ("cloudflared", "wapiti-endpoint")
_TEARDOWN_CHECK_S = 20


def _compose_networks(client):
    """(default_net, lab_net) : noms réels des réseaux compose du projet, déduits du conteneur web.

    Compose nomme ses réseaux <projet>_<clé> ; le worker et le tunnel doivent partager le réseau
    default pour que les alias DNS 'cloudflared'/'wapiti-endpoint' résolvent."""
    me = client.containers.get(socket.gethostname())
    project = me.labels.get("com.docker.compose.project", "penforge")
    return f"{project}_default", f"{project}_lab", project


def _find_running(client, service):
    """Conteneur en cours d'exécution fournissant ce service OOB, qu'il vienne du SDK (nom = service)
    ou d'un démarrage manuel `docker compose --profile oob up` (label de service compose)."""
    for c in client.containers.list(filters={"status": "running"}):
        if c.name == service or c.labels.get("com.docker.compose.service") == service:
            return c
    return None


def _ensure_image(client):
    try:
        client.images.get(_WAPITI_IMAGE)
    except docker_sdk.errors.ImageNotFound:
        log.info("oob : build de l'image %s", _WAPITI_IMAGE)
        client.images.build(path=_WAPITI_CONTEXT, tag=_WAPITI_IMAGE, rm=True)


def _remove_stopped(client, name):
    """Supprime un conteneur SDK arrêté pour le recréer avec les réseaux courants. Un conteneur arrêté
    garde l'ID de son réseau d'origine : quand compose recrée le projet, cet ID disparaît et Docker
    refuse de le démarrer (404 'network not found'). Retourne True si le conteneur est en cours
    d'exécution, False s'il n'existe pas ou vient d'être supprimé (à créer)."""
    try:
        c = client.containers.get(name)
    except docker_sdk.errors.NotFound:
        return False
    if c.status == "running":
        return True
    log.info("oob : suppression du conteneur %s arrêté (%s), recréation", name, c.status)
    c.remove(force=True)
    return False


def _ensure_oob_running():
    if docker_sdk is None:
        log.error("oob : SDK Docker indisponible, démarrage impossible")
        return
    client = docker_sdk.from_env()
    default_net, lab_net, project = _compose_networks(client)

    if not _find_running(client, "wapiti-endpoint") and not _remove_stopped(client, "wapiti-endpoint"):
        _ensure_image(client)
        log.info("oob : démarrage du conteneur wapiti-endpoint")
        client.containers.run(
            _WAPITI_IMAGE,
            name="wapiti-endpoint",
            detach=True,
            network=default_net,
            restart_policy={"Name": "unless-stopped"},
            labels={"com.docker.compose.project": project, "com.docker.compose.service": "wapiti-endpoint"},
        )
        client.networks.get(lab_net).connect("wapiti-endpoint", ipv4_address=_WAPITI_LAB_IP)

    if not _find_running(client, "cloudflared") and not _remove_stopped(client, "cloudflared"):
        try:
            client.images.get(_CLOUDFLARED_IMAGE)
        except docker_sdk.errors.ImageNotFound:
            log.info("oob : pull de l'image %s", _CLOUDFLARED_IMAGE)
            client.images.pull(_CLOUDFLARED_IMAGE)
        log.info("oob : démarrage du conteneur cloudflared")
        client.containers.run(
            _CLOUDFLARED_IMAGE,
            _CLOUDFLARED_CMD,
            name="cloudflared",
            detach=True,
            network=default_net,
            restart_policy={"Name": "unless-stopped"},
            labels={"com.docker.compose.project": project, "com.docker.compose.service": "cloudflared"},
        )


def _oob_loop():
    # socket_timeout=None : la connexion ne doit pas expirer pendant un BLPOP bloquant. Le BLPOP
    # garde un délai serveur fini (heartbeat) qui renvoie None sans erreur et permet de détecter une
    # connexion morte. La valeur dépilée ne porte aucune donnée utile : seule la présence d'une
    # demande compte, l'opération ensuite est idempotente.
    client = redis.Redis.from_url(config.CELERY_BROKER_URL, socket_timeout=None, socket_keepalive=True)
    while True:
        try:
            item = client.blpop(config.OOB_START_KEY, timeout=30)
        except redis.TimeoutError:
            continue
        except Exception:
            log.exception("oob : connexion Redis perdue, nouvelle tentative")
            time.sleep(2)
            continue
        if item is None:
            continue
        try:
            _ensure_oob_running()
        except Exception:
            log.exception("oob : échec du démarrage de l'infra OOB")


def _active_scans():
    """Nombre de scans en cours (job non terminal). 0 = plus aucun scan n'utilise l'infra OOB."""
    with psycopg2.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM jobs WHERE status IN ('queued', 'pending', 'running')")
        return cur.fetchone()[0]


def _running_oob_containers():
    """Conteneurs OOB auto-créés actuellement en cours d'exécution (par nom exact)."""
    client = docker_sdk.from_env()
    out = []
    for name in _OOB_SERVICES:
        try:
            c = client.containers.get(name)
        except docker_sdk.errors.NotFound:
            continue
        if c.status == "running":
            out.append(c)
    return out


def _teardown_loop():
    """Stoppe l'infra OOB quand plus aucun scan n'est actif depuis OOB_IDLE_STOP_S, fermant le tunnel
    public. On stoppe sans supprimer : le prochain step OOB relance les conteneurs instantanément."""
    if docker_sdk is None:
        return
    last_active = time.monotonic()
    while True:
        time.sleep(_TEARDOWN_CHECK_S)
        try:
            if _active_scans() > 0:
                last_active = time.monotonic()
                continue
            if time.monotonic() - last_active < config.OOB_IDLE_STOP_S:
                continue
            for c in _running_oob_containers():
                log.info("oob : arrêt auto du conteneur %s (aucun scan actif)", c.name)
                c.stop()
        except Exception:
            log.exception("oob : échec de l'arrêt auto de l'infra OOB")


def start_oob_manager():
    threading.Thread(target=_oob_loop, daemon=True, name="oob-manager").start()
    threading.Thread(target=_teardown_loop, daemon=True, name="oob-teardown").start()
