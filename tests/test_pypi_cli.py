import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pypi_cli import __version__  # noqa: E402
from pypi_cli import cli  # noqa: E402


class TestPypiCliUnit(unittest.TestCase):
    def test_normalize_name(self):
        self.assertEqual(cli.normalize_name("Scikit_Learn"), "scikit-learn")
        self.assertEqual(cli.normalize_name("zope.interface"), "zope-interface")

    def test_parse_target(self):
        self.assertEqual(cli.parse_target("requests==2.31.0"), ("requests", "2.31.0", None))
        self.assertEqual(cli.parse_target("pydantic@1.10.12"), ("pydantic", "1.10.12", None))
        pkg, ver, err = cli.parse_target("bad/name")
        self.assertIsNone(pkg)
        self.assertIn("PEP 508", err)
        pkg, ver, err = cli.parse_target("requests==1.0;rm")
        self.assertIsNone(pkg)
        self.assertIn("invalid version", err)

    def test_resolve_license(self):
        self.assertEqual(cli.resolve_license({"license_expression": "MIT"}), "MIT")
        self.assertEqual(
            cli.resolve_license({"classifiers": ["License :: OSI Approved :: Apache Software License"]}),
            "Apache Software License",
        )

    def test_parse_dep_specs_from_requirements(self):
        with tempfile.TemporaryDirectory() as td:
            req = Path(td) / "requirements.txt"
            req.write_text("# comment\nrequests>=2.31.0\nfastapi[standard]==0.115.0 ; python_version >= '3.10'\n-r other.txt\n", encoding="utf-8")
            parsed = cli._parse_dep_specs_from_file(req)
            self.assertEqual(parsed, [("requests", ">=2.31.0"), ("fastapi", "==0.115.0")])

    def test_parse_dep_specs_from_pyproject(self):
        with tempfile.TemporaryDirectory() as td:
            toml = Path(td) / "pyproject.toml"
            toml.write_text('[project]\nname = "demo"\ndependencies = ["httpx>=0.27", "pydantic>=2.0"]\n', encoding="utf-8")
            parsed = cli._parse_dep_specs_from_file(toml)
            self.assertEqual(parsed, [("httpx", ">=0.27"), ("pydantic", ">=2.0")])

    def test_cli_version_and_help(self):
        res = subprocess.run([sys.executable, str(ROOT / "cli.py"), "--version"], capture_output=True, text=True, check=True)
        self.assertEqual(res.stdout.strip(), f"pypi-cli {__version__}")

        res_help = subprocess.run([sys.executable, str(ROOT / "cli.py"), "--help"], capture_output=True, text=True, check=True)
        self.assertIn("audit", res_help.stdout)
        self.assertIn("outdated", res_help.stdout)
        self.assertIn("mcp", res_help.stdout)


@unittest.skipUnless(os.environ.get("LIVE_TEST"), "Set LIVE_TEST=1 to run live PyPI/OSV tests")
class TestPypiCliLive(unittest.TestCase):
    def test_info_json(self):
        res = subprocess.run([sys.executable, str(ROOT / "cli.py"), "info", "requests", "--json"], capture_output=True, text=True, check=True)
        data = json.loads(res.stdout)
        self.assertEqual(data["name"], "requests")
        self.assertTrue(data["version"])

    def test_audit_known_vulnerable_version(self):
        res = subprocess.run([sys.executable, str(ROOT / "cli.py"), "audit", "requests==2.25.0", "--json"], capture_output=True, text=True, check=True)
        data = json.loads(res.stdout)
        self.assertEqual(data["name"], "requests")
        self.assertGreater(data["count"], 0)

    def test_outdated_json(self):
        with tempfile.TemporaryDirectory() as td:
            req = Path(td) / "requirements.txt"
            req.write_text("requests==2.25.0\n", encoding="utf-8")
            res = subprocess.run([sys.executable, str(ROOT / "cli.py"), "outdated", str(req), "--json"], capture_output=True, text=True, check=True)
            data = json.loads(res.stdout)
            self.assertEqual(data["count"], 1)
            self.assertEqual(data["packages"][0]["name"], "requests")

    def test_mcp_stdio(self):
        payload = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "pypi_info", "arguments": {"package": "six"}}}),
        ]) + "\n"
        res = subprocess.run([sys.executable, str(ROOT / "cli.py"), "mcp"], input=payload, capture_output=True, text=True, check=True)
        lines = [json.loads(line) for line in res.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["result"]["serverInfo"]["version"], __version__)
        self.assertEqual(len(lines[1]["result"]["tools"]), 8)
        info = json.loads(lines[2]["result"]["content"][0]["text"])
        self.assertEqual(info["name"], "six")


if __name__ == "__main__":
    unittest.main()
