import os
import re
import subprocess
import threading

_TIMEOUT_SHERLOCK = 1800
_TIMEOUT_MAIGRET = 3600  # doit rester inférieur à OSINT_TIMEOUT (limite Celery de la tâche)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[mGKHF]")


def _strip_ansi(text):
    return _ANSI_RE.sub("", text)


def _run_capture(argv, timeout):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return ""
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout or ""
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", errors="replace")
        return _strip_ansi(partial) + f"\n(timeout après {timeout}s, résultats partiels)\n"
    output = _strip_ansi(result.stdout)
    if result.stderr.strip():
        output += "\n--- stderr ---\n" + _strip_ansi(result.stderr)
    return output


USERNAME_TOOLS = ("sherlock", "maigret")


def run_username(username, outdir, options):
    report = os.path.join(outdir, "username-report.txt")

    results = {}

    def _sherlock():
        argv = ["sherlock", username, "--timeout", "15", "--print-found", "--no-color"]
        if options["sherlock_nsfw"]:
            argv.append("--nsfw")
        for site in options["sherlock_sites"]:
            argv += ["--site", site]
        results["sherlock"] = _run_capture(argv, _TIMEOUT_SHERLOCK)

    def _maigret():
        try:
            import maigret as _maigret  # noqa: F401
        except ImportError:
            results["maigret"] = ""
            return
        argv = ["maigret", username, "--no-color", "--timeout", "15"]
        if options["maigret_tags"]:
            argv += ["--tags", ",".join(options["maigret_tags"])]
        else:
            argv.append("-a")
        argv.append("--html")
        results["maigret"] = _run_capture(argv, _TIMEOUT_MAIGRET)

    runners = {"sherlock": _sherlock, "maigret": _maigret}
    threads = [threading.Thread(target=runners[t], daemon=True) for t in options["tools"]]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    sep = "=" * 52
    parts = []
    sherlock_out = results.get("sherlock", "")
    if sherlock_out:
        parts += [sep, "Sherlock (rapide, sites NSFW inclus)", sep, sherlock_out]
    maigret_out = results.get("maigret", "")
    if maigret_out:
        parts += [sep, "Maigret (approfondi, 3100+ sites)", sep, maigret_out]
    output = "\n".join(parts) if parts else "(aucun résultat)"

    with open(report, "w", encoding="utf-8") as fh:
        fh.write(output)
    return output
