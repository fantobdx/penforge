"""Test unitaire de `_analyze_droopescan` (penforge.pentest.runner).

Aucun échantillon positif réel n'est disponible localement (tous les scans de test n'ont
rencontré que le cas négatif "is not running"). Les textes positifs ci-dessous sont donc
construits à partir du format réel confirmé par lecture directe du code source du paquet
PyPI `droopescan` (1.45.1) :
- couleurs ANSI : dscan/common/enum.py (green=\x1b[92m, blue=\x1b[94m, endc=\x1b[0m,
  red=\x1b[91m)
- gabarits : dscan/common/template/enumerate_version.mustache,
  enumerate_plugins.mustache (réutilisé pour plugins et themes), enumerate_interesting.mustache
- valeurs du champ "noun" (ex. "interesting urls", multi-mot) : dscan/common/functions.py
  (clés 'version', 'themes', 'plugins', 'interesting urls') et dscan/common/output.py
  ('Noun' = enumerate.capitalize()).

Lancer : python3 -m unittest tests/test_droopescan_analyzer.py -v
(depuis un environnement où `penforge` est installé, ex. le venv du projet : .venv)
"""

import unittest

from penforge.pentest.runner import _analyze_droopescan


class AnalyzeDroopescanTest(unittest.TestCase):
    def test_cms_not_detected_returns_no_finding(self):
        text = (
            "[+] Accepted redirect to https://example.com/\n"
            "\x1b[91m[+] It is possible that https://example.com/ is not running drupal. "
            "If you disagree, please specify a --method.\x1b[0m\n"
        )
        self.assertEqual(_analyze_droopescan(text), [])

    def test_version_found_produces_info_finding(self):
        text = (
            "\x1b[92m[+] Possible version(s):\x1b[0m\n"
            "    7.80\n"
            "    7.81\n"
        )
        findings = _analyze_droopescan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")
        self.assertIn("7.80", findings[0]["title"])
        self.assertIn("7.81", findings[0]["title"])

    def test_plugin_found_produces_info_finding(self):
        text = (
            "\x1b[92m[+] Plugins found:\x1b[0m\n"
            "    webform \x1b[94mhttps://example.com/sites/all/modules/webform\x1b[0m\n"
        )
        findings = _analyze_droopescan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")
        self.assertIn("webform", findings[0]["title"])

    def test_sensitive_interesting_url_produces_medium_finding(self):
        text = (
            "\x1b[92m[+] Possible interesting urls found:\x1b[0m\n"
            "    Default admin page - \x1b[94mhttps://example.com/user/login\x1b[0m\n"
        )
        findings = _analyze_droopescan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("admin page", findings[0]["title"])

    def test_non_sensitive_interesting_url_produces_info_finding(self):
        text = (
            "\x1b[92m[+] Possible interesting urls found:\x1b[0m\n"
            "    Sitemap - \x1b[94mhttps://example.com/sitemap.xml\x1b[0m\n"
        )
        findings = _analyze_droopescan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")

    def test_combined_version_and_plugins_and_interesting(self):
        text = (
            "\x1b[92m[+] Possible version(s):\x1b[0m\n"
            "    7.80\n"
            "\x1b[92m[+] Themes found:\x1b[0m\n"
            "    bartik \x1b[94mhttps://example.com/themes/bartik\x1b[0m\n"
            "\x1b[92m[+] Possible interesting urls found:\x1b[0m\n"
            "    Changelog file - \x1b[94mhttps://example.com/CHANGELOG.txt\x1b[0m\n"
        )
        findings = _analyze_droopescan(text)
        severities = sorted(f["severity"] for f in findings)
        self.assertEqual(len(findings), 3)
        self.assertEqual(severities, ["info", "info", "medium"])


if __name__ == "__main__":
    unittest.main()
