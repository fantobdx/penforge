import sys

import click

from penforge.pentest.runner import log_error, log_ok, log_info, banner, parse_targets


@click.group()
def cli():
    """PenForge — orchestrateur de pentest automatisé."""


@cli.command()
@click.option("-d", "--domain", default=None, help="Démarre un scan sur ce domaine ou cette URL (ex. https://host/app/1/).")
@click.option("-f", "--file", "file_path", default=None, type=click.Path(exists=True),
              help="Démarre un scan par cible de ce fichier (domaine ou URL, une par ligne).")
@click.option("--no-msf", is_flag=True, help="Ne pas ajouter l'étape Metasploit en fin de scan.")
@click.option("--exclude", "excluded_steps", multiple=True, help="Étapes à exclure (répétable).")
def scan(domain, file_path, no_msf, excluded_steps):
    """Démarre un ou plusieurs scans via la file Celery."""
    if not domain and not file_path:
        raise click.UsageError("Fournir --domain ou --file.")
    if domain:
        text = domain
    else:
        with open(file_path, encoding="utf-8") as fh:
            text = fh.read()
    targets, invalid = parse_targets(text)
    if invalid:
        log_error(f"cibles invalides ignorées : {', '.join(invalid)}")
    if not targets:
        log_error("aucune cible valide à ajouter.")
        sys.exit(1)
    from penforge.worker.scheduler import start_scan
    scan_ids = [start_scan(t, with_msf=not no_msf, excluded_steps=list(excluded_steps)) for t in targets]
    log_ok(f"{len(scan_ids)} scan(s) démarré(s) (scans {', '.join(map(str, scan_ids))}).")
    log_info("Exécutés par le worker Celery.")
    sys.exit(1 if invalid else 0)


@cli.command()
@click.argument("scan_id", type=int)
def resume(scan_id):
    """Reprend un scan interrompu."""
    from penforge.worker.scheduler import resume_scan
    if resume_scan(scan_id):
        log_ok(f"Scan {scan_id} repris.")
    else:
        log_error(f"Scan {scan_id} non repris (inexistant ou déjà actif).")
        sys.exit(1)


@cli.command("report")
@click.option("--scan-id", "scan_id", type=int, required=True, help="ID du scan à exporter.")
@click.option("--output", "output_path", default=None, type=click.Path(),
              help="Fichier Markdown de sortie (défaut : stdout).")
def report(scan_id, output_path):
    """Exporte le rapport Markdown d'un scan (mêmes données et même template Jinja
    que la route web /scan/<id>/export.md — rendu en process, sans appel HTTP)."""
    import os

    import jinja2
    import penforge.web as _web
    from penforge.db.scans import PRIORITY_CHOICES, get_scan_report_data

    data = get_scan_report_data(scan_id)
    if data is None:
        log_error(f"Scan {scan_id} introuvable.")
        sys.exit(1)

    templates_dir = os.path.join(os.path.dirname(_web.__file__), "templates")
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(templates_dir))
    body = env.get_template("scan_export.md").render(priority_choices=PRIORITY_CHOICES, **data)

    if output_path:
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(body)
        log_ok(f"Rapport écrit dans {output_path}.")
    else:
        click.echo(body)


@cli.command("ai-report")
@click.option("--scan-id", "scan_id", type=int, required=True, help="ID du scan clos dont le rapport IA est régénéré.")
def ai_report(scan_id):
    """Régénère le rapport de synthèse IA d'un scan clos (appel à Claude via le CLI, comme en fin de scan)."""
    from penforge import config
    from penforge.db.scans import get_scan_report_data
    from penforge.pentest.steps.ai_report import generate_ai_report

    if get_scan_report_data(scan_id) is None:
        log_error(f"Scan {scan_id} introuvable.")
        sys.exit(1)
    generate_ai_report(scan_id)
    log_ok(f"Rapport IA du scan {scan_id} généré dans {config.SCANS_ROOT}/{scan_id}/.")


@cli.command("metasploit-auto")
@click.argument("target")
@click.option("--no-launch", is_flag=True, help="Lister les modules candidats sans les lancer.")
@click.option("--min-rank", default="great", help="Rang minimal des modules (défaut : great).")
@click.option("--ports", default=None, help="Ports db_nmap (ex. 1-1000).")
def metasploit_auto(target, no_launch, min_rank, ports):
    """Mode metasploit-auto : db_nmap + matching ciblé par techno/version."""
    import signal
    from penforge.pentest.steps.metasploit import run_metasploit_auto

    def _handler(sig, frame):
        sys.exit(0)
    signal.signal(signal.SIGINT, _handler)
    signal.signal(signal.SIGTERM, _handler)

    sys.exit(run_metasploit_auto(target, launch=not no_launch, min_rank=min_rank, ports=ports))


@cli.command("net-scan")
@click.argument("cidr")
@click.option("--udp", is_flag=True, help="Ajoute un sweep UDP (plus lent) en plus du TCP.")
@click.option("--confirm-public-range", "confirm_public", is_flag=True,
              help="Confirme l'autorisation de scanner cette plage (requis si elle n'est pas locale/privée).")
def net_scan(cidr, udp, confirm_public):
    """Scan réseau CIDR/UDP autonome (nmap), hors pipeline normal. Ne vérifie aucun périmètre
    contractuel : --confirm-public-range n'est qu'une confirmation explicite de l'utilisateur."""
    import signal
    from penforge.pentest.steps.net_scan import run_net_scan

    def _handler(sig, frame):
        sys.exit(0)
    signal.signal(signal.SIGINT, _handler)
    signal.signal(signal.SIGTERM, _handler)

    sys.exit(run_net_scan(cidr, udp=udp, confirm_public=confirm_public))


@cli.command("caido-workflows")
def caido_workflows():
    """Installe dans Caido les workflows PenForge absents (passifs : secrets, en-têtes ; convert : JWT)."""
    from penforge.pentest import caido

    client = caido._get_client()
    if client is None:
        log_error("Caido non configuré (CAIDO_ENABLED, CAIDO_GRAPHQL_URL, CAIDO_PAT).")
        sys.exit(1)
    if not client.is_reachable():
        log_error("Caido injoignable ou non authentifié.")
        sys.exit(1)
    created, updated, refused = client.ensure_workflows(caido.WORKFLOW_DEFINITIONS)
    if created:
        log_ok(f"Workflows Caido installés : {', '.join(created)}.")
    if updated:
        log_ok(f"Workflows Caido mis à jour : {', '.join(updated)}.")
    if not created and not updated and not refused:
        log_info("Tous les workflows PenForge sont déjà à jour dans Caido.")
    for name, reason in refused:
        log_error(f"workflow {name} refusé par Caido ({reason}) : vérifier les permissions du PAT.")
    if refused:
        sys.exit(1)
