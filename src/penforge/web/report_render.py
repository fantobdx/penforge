"""Classification et mise en forme générique des rapports de step pour l'affichage web.

Un seul point d'entrée, `classify_report`, utilisé pour toutes les étapes quel que soit l'outil :
il n'a aucune connaissance du step_id, seulement du nom de fichier et du contenu brut déjà lu.
"""

import json
import os

_HTML_PREFIXES = ("<!doctype html", "<html")


def _pretty_json(content):
    """Reformate `content` en JSON indenté si possible (objet unique, JSON Lines, ou documents
    JSON concaténés sans séparateur). Retourne None si le contenu n'est pas du JSON exploitable."""
    stripped = content.strip()
    if not stripped:
        return None

    # 1. Un seul document JSON (objet ou tableau).
    try:
        value = json.loads(stripped)
        return json.dumps(value, indent=2, ensure_ascii=False)
    except json.JSONDecodeError:
        pass

    # 2. JSON Lines : chaque ligne non vide est un document JSON indépendant.
    lines = [line for line in stripped.splitlines() if line.strip()]
    if lines:
        try:
            values = [json.loads(line) for line in lines]
        except json.JSONDecodeError:
            values = None
        if values is not None:
            return "\n\n".join(json.dumps(v, indent=2, ensure_ascii=False) for v in values)

    # 3. Documents JSON concaténés sans séparateur (ex. sploitctl : plusieurs `searchsploit -j`
    # collés les uns aux autres).
    decoder = json.JSONDecoder()
    pos = 0
    length = len(stripped)
    values = []
    while pos < length:
        while pos < length and stripped[pos].isspace():
            pos += 1
        if pos >= length:
            break
        try:
            value, end = decoder.raw_decode(stripped, pos)
        except json.JSONDecodeError:
            return None
        values.append(value)
        pos = end
    if len(values) >= 2:
        return "\n\n".join(json.dumps(v, indent=2, ensure_ascii=False) for v in values)

    return None


def classify_report(report_path, content):
    """Détermine comment afficher le contenu d'un rapport de step.

    Retourne (kind, contenu_affichable) avec kind in {"html", "json", "text"}. Le contenu
    affichable est reformaté (JSON indenté) quand kind == "json", inchangé sinon.
    """
    if not content:
        return "text", content

    ext = os.path.splitext(report_path or "")[1].lower()
    stripped_lower = content.lstrip().lower()
    if ext in (".html", ".htm") or stripped_lower.startswith(_HTML_PREFIXES):
        return "html", content

    pretty = _pretty_json(content)
    if pretty is not None:
        return "json", pretty

    return "text", content
