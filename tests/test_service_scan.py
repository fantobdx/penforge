"""Tests unitaires du scan de services réseau (nmap -sV + NSE).

- targeting._parse_service_version / _profile_from_nmap : extraction produit/version des bannières
  -sV, fixtures tirées de la sortie nmap réelle d'un scan (OpenSSH 9.2p1, Pure-FTPd, MariaDB 10.3.23).
- runner._analyze_service_scan : détection des findings sur la sortie -oN des scripts NSE, formats
  construits d'après les blocs @output officiels des scripts (/usr/share/nmap/scripts/*.nse).

Lancer : python3 -m unittest tests/test_service_scan.py -v
(depuis le venv du projet où `penforge` est installé).
"""

import os
import tempfile
import unittest

import penforge.pentest.runner as _runner
from penforge.pentest.runner import _analyze_service_scan
from penforge.pentest import targeting


_NMAP_SV_REPORT = """\
Starting Nmap 7.93 ( https://nmap.org )
Nmap scan report for michellethornexxxposed.com (204.13.48.43)
Host is up (0.070s latency).
PORT     STATE  SERVICE  VERSION
21/tcp   open   ftp      Pure-FTPd (with SSL/TLS)
22/tcp   open   ssh      OpenSSH 9.2p1 Debian 2+deb12u10 (protocol 2.0)
80/tcp   open   http     Apache httpd
3306/tcp open   mysql    MariaDB 10.3.23 or earlier (unauthorized)
"""


class ParseServiceVersionTest(unittest.TestCase):
    def test_openssh_banner(self):
        self.assertEqual(
            targeting._parse_service_version("OpenSSH 9.2p1 Debian 2+deb12u10 (protocol 2.0)"),
            ("OpenSSH", "9.2p1"),
        )

    def test_mariadb_banner(self):
        self.assertEqual(
            targeting._parse_service_version("MariaDB 10.3.23 or earlier (unauthorized)"),
            ("MariaDB", "10.3.23"),
        )

    def test_product_without_version(self):
        self.assertEqual(
            targeting._parse_service_version("Pure-FTPd (with SSL/TLS)"),
            ("Pure-FTPd", None),
        )

    def test_empty_column(self):
        self.assertEqual(targeting._parse_service_version(""), (None, None))
        self.assertEqual(targeting._parse_service_version(None), (None, None))


class ProfileFromNmapTest(unittest.TestCase):
    def _profile(self, report_text, findings=()):
        fd, path = tempfile.mkstemp(suffix=".txt")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(report_text)
            return targeting._profile_from_nmap(path, list(findings))
        finally:
            os.unlink(path)

    def test_services_extracted(self):
        profile = self._profile(_NMAP_SV_REPORT)
        services = {s["port"]: s for s in profile["services"]}
        self.assertEqual(services[22]["product"], "OpenSSH")
        self.assertEqual(services[22]["version"], "9.2p1")
        self.assertEqual(services[3306]["product"], "MariaDB")
        self.assertEqual(services[3306]["version"], "10.3.23")
        self.assertEqual(services[21]["product"], "Pure-FTPd")
        self.assertIsNone(services[21]["version"])

    def test_service_products_only_versioned(self):
        profile = self._profile(_NMAP_SV_REPORT)
        # Reproduit le filtrage de get_service_products sans toucher à la DB : seuls les services
        # produit+version remontent (Pure-FTPd sans version est écarté).
        products = [
            (s["product"], s["version"])
            for s in profile["services"] if s["product"] and s["version"]
        ]
        self.assertIn(("OpenSSH", "9.2p1"), products)
        self.assertIn(("MariaDB", "10.3.23"), products)
        self.assertNotIn(("Pure-FTPd", None), products)


class AnalyzeServiceScanTest(unittest.TestCase):
    def setUp(self):
        self._saved_domain = getattr(_runner, "DOMAIN", None)
        _runner.DOMAIN = "target.example"

    def tearDown(self):
        _runner.DOMAIN = self._saved_domain

    def test_mysql_empty_password_root(self):
        text = (
            "| mysql-empty-password:\n"
            "|   anonymous account has empty password\n"
            "|_  root account has empty password\n"
        )
        findings = _analyze_service_scan(text)
        titles = [f["title"] for f in findings]
        self.assertIn("MySQL : compte 'root' sans mot de passe", titles)
        self.assertIn("MySQL : compte 'anonymous' sans mot de passe", titles)
        self.assertTrue(all(f["severity"] == "critical" for f in findings))

    def test_mysql_cve_2012_2122(self):
        text = (
            "| mysql-vuln-cve2012-2122:\n"
            "|   VULNERABLE:\n"
            "|   Authentication bypass in MySQL servers.\n"
            "|     State: VULNERABLE\n"
            "|     IDs:  CVE:CVE-2012-2122\n"
        )
        findings = _analyze_service_scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertIn("CVE-2012-2122", findings[0]["title"])

    def test_ftp_vsftpd_backdoor(self):
        text = (
            "| ftp-vsftpd-backdoor:\n"
            "|   VULNERABLE:\n"
            "|   vsFTPd version 2.3.4 backdoor\n"
            "|     State: VULNERABLE (Exploitable)\n"
            "|     IDs:  CVE:CVE-2011-2523  BID:48539\n"
        )
        findings = _analyze_service_scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertIn("vsFTPd", findings[0]["title"])
        joined = " ".join(c["command"] for c in findings[0]["commands"])
        self.assertIn("vsftpd_234_backdoor", joined)

    def test_sshv1_supported(self):
        text = "|_sshv1: Server supports SSHv1\n"
        findings = _analyze_service_scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")

    def test_ssh_password_auth_enabled(self):
        text = (
            "| ssh-auth-methods:\n"
            "|   Supported authentication methods:\n"
            "|     publickey\n"
            "|     password\n"
        )
        findings = _analyze_service_scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "low")

    def test_ssh_publickey_only_no_finding(self):
        text = (
            "| ssh-auth-methods:\n"
            "|   Supported authentication methods:\n"
            "|     publickey\n"
        )
        self.assertEqual(_analyze_service_scan(text), [])

    def test_mysql_info_alone_no_finding(self):
        text = (
            "| mysql-info:\n"
            "|   Protocol: 10\n"
            "|   Version: 10.3.23-MariaDB\n"
        )
        self.assertEqual(_analyze_service_scan(text), [])


if __name__ == "__main__":
    unittest.main()
