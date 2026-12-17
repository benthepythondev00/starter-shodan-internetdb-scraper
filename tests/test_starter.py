import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

import shodan_internetdb_cli  # noqa: E402

SAMPLE = json.loads((ROOT / "examples/sample-output.json").read_text(encoding="utf-8"))
RAW_ROWS = [
    {key: row[key] for key in shodan_internetdb_cli.ACTOR_FIELDS + ["error"] if key in row}
    for row in SAMPLE
]

IPV6_ROW = {
    "ip_address": "2001:4860:4860::8888",
    "ports": [53, 80, 445, 3389, 9200],
    "hostnames": ["dns.google"],
    "vulnerabilities": ["CVE-2024-0001", "CVE-2024-0002"],
    "cpes": ["cpe:/a:x:y", "cpe:/a:a:b"],
    "tags": ["cloud", "self-signed"],
    "source": "Shodan InternetDB",
    "scraped_at": "2026-12-17T00:00:00+00:00",
}

MALFORMED_ROW = {
    "ip_address": "not-an-ip",
    "ports": "bad",
    "hostnames": None,
    "vulnerabilities": None,
    "cpes": "x",
    "tags": [None, "Cloud", "SELF-SIGNED"],
    "source": "Shodan InternetDB",
    "scraped_at": None,
}

SAMPLE_REQUEST = {
    "ips": ["8.8.8.8", "1.1.1.1", "192.0.2.1"],
}


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


def http_error(code, error_type, message):
    body = json.dumps({"error": {"type": error_type, "message": message}}).encode("utf-8")
    return HTTPError("https://api.apify.com/test", code, "error", {}, io.BytesIO(body))


class ShodanInternetDbStarterTests(unittest.TestCase):
    def test_input_cleaning_and_ip_validation(self) -> None:
        self.assertEqual(shodan_internetdb_cli.clean_ips(), [])
        self.assertEqual(
            shodan_internetdb_cli.clean_ips(
                [" 8.8.8.8 ", "8.8.8.8", "", None, "1.1.1.1", "2001:4860:4860::8888"]
            ),
            ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"],
        )
        many = [f"10.0.0.{i % 250}.{i // 250}" for i in range(1005)]
        self.assertEqual(len(shodan_internetdb_cli.clean_ips(many)), 1000)
        self.assertEqual(
            shodan_internetdb_cli.build_input(),
            {"ipAddress": "8.8.8.8", "maxResults": 1},
        )
        self.assertEqual(
            shodan_internetdb_cli.build_input(" 1.1.1.1 "),
            {"ipAddress": "1.1.1.1", "maxResults": 1},
        )
        self.assertEqual(
            shodan_internetdb_cli.build_input("   "),
            {"ipAddress": "8.8.8.8", "maxResults": 1},
        )
        self.assertEqual(
            shodan_internetdb_cli.build_input("2001:4860:4860::8888"),
            {"ipAddress": "2001:4860:4860::8888", "maxResults": 1},
        )
        self.assertEqual(shodan_internetdb_cli.ip_version("8.8.8.8"), "ipv4")
        self.assertEqual(shodan_internetdb_cli.ip_version(" 192.0.2.1 "), "ipv4")
        self.assertEqual(
            shodan_internetdb_cli.ip_version("2001:4860:4860::8888"), "ipv6"
        )
        self.assertEqual(shodan_internetdb_cli.ip_version("::1"), "ipv6")
        for bad in (
            None,
            "",
            "   ",
            "not-an-ip",
            "192.0.2.1/24",
            "999.1.1.1",
            "8.8.8.8:80",
        ):
            self.assertIsNone(shodan_internetdb_cli.ip_version(bad), bad)

    def test_caps_and_run_url(self) -> None:
        self.assertAlmostEqual(shodan_internetdb_cli.per_run_cap(), 0.00305, places=6)
        self.assertAlmostEqual(
            shodan_internetdb_cli.estimate_cap(["8.8.8.8"]), 0.00305, places=6
        )
        self.assertAlmostEqual(
            shodan_internetdb_cli.estimate_cap(["8.8.8.8", "1.1.1.1", "192.0.2.1"]),
            0.00915,
            places=6,
        )
        thousand = [f"10.0.0.{i % 250}.{i // 250}" for i in range(1000)]
        self.assertAlmostEqual(
            shodan_internetdb_cli.estimate_cap(thousand), 3.05, places=6
        )
        self.assertAlmostEqual(
            shodan_internetdb_cli.per_run_cap(1024), 0.00305, places=6
        )
        self.assertAlmostEqual(
            shodan_internetdb_cli.per_run_cap(2048), 0.0031, places=6
        )
        self.assertAlmostEqual(
            shodan_internetdb_cli.charge_per_run(None, 3), 0.00305, places=6
        )
        self.assertAlmostEqual(
            shodan_internetdb_cli.charge_per_run(0.01, 3), 0.00333, places=6
        )
        self.assertAlmostEqual(
            shodan_internetdb_cli.charge_per_run(0.006, 3), 0.002, places=6
        )
        self.assertAlmostEqual(
            shodan_internetdb_cli.charge_per_run(0.01, 1), 0.01, places=6
        )
        url = shodan_internetdb_cli.build_run_url(
            max_charge_usd=0.00305, timeout_secs=120, memory_mb=512
        )
        self.assertIn(
            "/acts/benthepythondev~shodan-internetdb-scraper/run-sync-get-dataset-items?",
            url,
        )
        self.assertIn("maxTotalChargeUsd=0.00305", url)
        self.assertIn("timeout=120", url)
        self.assertIn("memory=512", url)

    def test_list_and_port_helpers(self) -> None:
        self.assertEqual(
            shodan_internetdb_cli.int_ports([53, "443", True, None, "x", 443, 22.5]),
            [53, 443, 443],
        )
        self.assertEqual(shodan_internetdb_cli.int_ports("bad"), [])
        self.assertEqual(
            shodan_internetdb_cli.risky_ports_for([53, 443, 3389, 3389, 22, 23, 445, 9200]),
            [23, 445, 3389, 9200],
        )
        self.assertEqual(
            shodan_internetdb_cli.web_ports_for([53, 80, 443, 8080, 8443, 123]),
            [80, 443, 8080, 8443],
        )

    def test_normalize_rows_adds_derived_fields_and_run_totals(self) -> None:
        normalized = shodan_internetdb_cli.normalize_rows(RAW_ROWS)
        self.assertEqual(normalized, SAMPLE)
        first = normalized[0]
        self.assertIsNone(first["error"])
        self.assertFalse(first["has_error"])
        self.assertEqual(first["ip_version"], "ipv4")
        self.assertEqual(first["port_count"], 2)
        self.assertTrue(first["has_ports"])
        self.assertEqual(first["risky_ports"], [])
        self.assertEqual(first["risky_port_count"], 0)
        self.assertFalse(first["has_risky_ports"])
        self.assertEqual(first["web_ports"], [443])
        self.assertEqual(first["web_port_count"], 1)
        self.assertTrue(first["has_web_ports"])
        self.assertEqual(first["hostname_count"], 2)
        self.assertEqual(first["cpe_count"], 0)
        self.assertEqual(first["tag_count"], 1)
        self.assertEqual(first["vulnerability_count"], 0)
        self.assertFalse(first["has_vulnerabilities"])
        self.assertFalse(first["is_cloud"])
        self.assertFalse(first["has_self_signed"])
        self.assertEqual(first["records_returned"], 3)
        self.assertEqual(first["unique_ips"], 3)
        self.assertEqual(first["resolved_count"], 2)
        self.assertEqual(first["error_count"], 1)
        self.assertEqual(first["total_ports"], 9)
        self.assertEqual(first["unique_port_count"], 7)
        self.assertEqual(first["risky_ip_count"], 0)
        self.assertEqual(first["total_vulnerabilities"], 0)
        self.assertEqual(first["vulnerable_ip_count"], 0)
        self.assertEqual(first["cloud_ip_count"], 0)
        self.assertEqual(first["max_port_count"], 7)
        self.assertEqual(first["ipv4_count"], 3)
        self.assertEqual(first["ipv6_count"], 0)
        second = normalized[1]
        self.assertEqual(second["port_count"], 7)
        self.assertEqual(second["web_ports"], [80, 443, 8080])
        self.assertEqual(second["cpe_count"], 1)
        self.assertEqual(second["tag_count"], 2)
        third = normalized[2]
        self.assertTrue(third["has_error"])
        self.assertIn("sgeQlrLt3YHArujMR", third["error"])
        self.assertEqual(third["ip_version"], "ipv4")
        self.assertEqual(third["port_count"], 0)
        self.assertFalse(third["has_ports"])

        edge = shodan_internetdb_cli.normalize_rows(
            [IPV6_ROW, MALFORMED_ROW, shodan_internetdb_cli.error_row("192.0.2.1", "boom")]
        )
        self.assertEqual(edge[0]["ip_version"], "ipv6")
        self.assertEqual(edge[0]["port_count"], 5)
        self.assertEqual(edge[0]["risky_ports"], [445, 3389, 9200])
        self.assertEqual(edge[0]["risky_port_count"], 3)
        self.assertTrue(edge[0]["has_risky_ports"])
        self.assertEqual(edge[0]["web_ports"], [80])
        self.assertEqual(edge[0]["vulnerability_count"], 2)
        self.assertTrue(edge[0]["has_vulnerabilities"])
        self.assertEqual(edge[0]["cpe_count"], 2)
        self.assertEqual(edge[0]["tag_count"], 2)
        self.assertTrue(edge[0]["is_cloud"])
        self.assertTrue(edge[0]["has_self_signed"])
        self.assertIsNone(edge[1]["ip_version"])
        self.assertEqual(edge[1]["port_count"], 0)
        self.assertEqual(edge[1]["tag_count"], 3)
        self.assertTrue(edge[1]["is_cloud"])
        self.assertTrue(edge[1]["has_self_signed"])
        self.assertIsNone(edge[1]["error"])
        self.assertFalse(edge[1]["has_error"])
        self.assertTrue(edge[2]["has_error"])
        self.assertEqual(edge[0]["records_returned"], 3)
        self.assertEqual(edge[0]["unique_ips"], 3)
        self.assertEqual(edge[0]["resolved_count"], 2)
        self.assertEqual(edge[0]["error_count"], 1)
        self.assertEqual(edge[0]["total_ports"], 5)
        self.assertEqual(edge[0]["unique_port_count"], 5)
        self.assertEqual(edge[0]["risky_ip_count"], 1)
        self.assertEqual(edge[0]["total_vulnerabilities"], 2)
        self.assertEqual(edge[0]["vulnerable_ip_count"], 1)
        self.assertEqual(edge[0]["cloud_ip_count"], 2)
        self.assertEqual(edge[0]["max_port_count"], 5)
        self.assertEqual(edge[0]["ipv4_count"], 1)
        self.assertEqual(edge[0]["ipv6_count"], 1)
        self.assertEqual(shodan_internetdb_cli.normalize_rows([]), [])
        malformed = shodan_internetdb_cli.normalize_rows([{"not": "a row"}])
        self.assertEqual(malformed[0]["records_returned"], 1)
        self.assertIsNone(malformed[0]["ip_version"])
        self.assertEqual(malformed[0]["unique_ips"], 0)
        single = shodan_internetdb_cli.normalize_row(IPV6_ROW)
        self.assertEqual(single["records_returned"], 1)
        self.assertEqual(single["resolved_count"], 1)
        self.assertEqual(single["ipv6_count"], 1)

    def test_error_row_and_run_all(self) -> None:
        row = shodan_internetdb_cli.error_row("192.0.2.1", "run failed")
        self.assertEqual(row["ip_address"], "192.0.2.1")
        self.assertEqual(row["source"], "Shodan InternetDB")
        self.assertIsNone(row["ports"])
        self.assertEqual(row["error"], "run failed")

        def fake_fetch(ip, token, max_charge_usd=None, timeout_secs=None, memory_mb=None):
            if ip == "192.0.2.1":
                raise shodan_internetdb_cli.ActorRunFailed("run failed for 192.0.2.1")
            return [dict(RAW_ROWS[0], ip_address=ip)]

        with patch.object(shodan_internetdb_cli, "fetch", side_effect=fake_fetch):
            rows = shodan_internetdb_cli.run_all(
                ["8.8.8.8", "192.0.2.1"], "token", memory_mb=512
            )
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["ip_address"], "8.8.8.8")
        self.assertEqual(rows[1]["error"], "run failed for 192.0.2.1")

        with patch.object(shodan_internetdb_cli, "urlopen", side_effect=http_error(400, "run-failed", "Actor run did not succeed (run ID: r1, status: FAILED).")):
            with self.assertRaises(shodan_internetdb_cli.ActorRunFailed) as caught:
                shodan_internetdb_cli.fetch("192.0.2.1", "token")
        self.assertIn("r1", str(caught.exception))
        with patch.object(shodan_internetdb_cli, "urlopen", side_effect=http_error(401, "unauthorized", "Invalid token")):
            with self.assertRaises(RuntimeError) as caught:
                shodan_internetdb_cli.fetch("8.8.8.8", "bad-token")
        self.assertIn("HTTP 401", str(caught.exception))
        self.assertIn("Invalid token", str(caught.exception))

    def test_fetch_builds_request_and_returns_rows(self) -> None:
        with patch.object(
            shodan_internetdb_cli, "urlopen", return_value=FakeResponse(RAW_ROWS[:1])
        ) as mocked:
            rows = shodan_internetdb_cli.fetch(
                "8.8.8.8",
                "token",
                max_charge_usd=0.00305,
                timeout_secs=120,
                memory_mb=512,
            )
        self.assertEqual(rows, RAW_ROWS[:1])
        request = mocked.call_args.args[0]
        self.assertEqual(
            request.full_url,
            shodan_internetdb_cli.build_run_url(
                max_charge_usd=0.00305, timeout_secs=120, memory_mb=512
            ),
        )
        self.assertEqual(
            json.loads(request.data.decode("utf-8")),
            {"ipAddress": "8.8.8.8", "maxResults": 1},
        )
        self.assertEqual(request.get_header("Authorization"), "Bearer token")

    def test_csv_output(self) -> None:
        rows = shodan_internetdb_cli.normalize_rows(RAW_ROWS)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts.csv"
            shodan_internetdb_cli.write_csv(rows, str(path))
            with path.open(encoding="utf-8", newline="") as handle:
                parsed = list(csv.DictReader(handle))
        self.assertEqual(len(parsed), 3)
        self.assertEqual(
            list(parsed[0].keys()),
            shodan_internetdb_cli.ACTOR_FIELDS + shodan_internetdb_cli.DERIVED_FIELDS,
        )
        self.assertEqual(parsed[0]["ip_address"], "8.8.8.8")
        self.assertEqual(parsed[0]["ports"], "53; 443")
        self.assertEqual(
            parsed[0]["hostnames"], "dns.google; ams-admin-auth.shimizu-group.co.jp"
        )
        self.assertEqual(parsed[0]["web_ports"], "443")
        self.assertEqual(parsed[0]["risky_ports"], "")
        self.assertEqual(parsed[0]["has_ports"], "true")
        self.assertEqual(parsed[0]["has_error"], "false")
        self.assertEqual(parsed[0]["is_cloud"], "false")
        self.assertEqual(parsed[1]["cpes"], "cpe:/a:cloudflare:cloudflare")
        self.assertEqual(parsed[1]["port_count"], "7")
        self.assertEqual(parsed[1]["web_ports"], "80; 443; 8080")
        self.assertEqual(parsed[2]["ports"], "")
        self.assertEqual(parsed[2]["scraped_at"], "")
        self.assertEqual(parsed[2]["has_error"], "true")
        self.assertIn("sgeQlrLt3YHArujMR", parsed[2]["error"])

    def test_ips_file_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ips.txt"
            path.write_text(
                "# comment\n\n8.8.8.8\n1.1.1.1\n8.8.8.8\n",
                encoding="utf-8",
            )
            commands = [
                [
                    sys.executable,
                    "python/shodan_internetdb_cli.py",
                    "--ip",
                    "2001:4860:4860::8888",
                    "--ips-file",
                    str(path),
                    "--max-charge",
                    "0.02",
                    "--timeout",
                    "120",
                    "--dry-run",
                ],
                [
                    "node",
                    "node/shodan_internetdb_cli.mjs",
                    "--ip",
                    "2001:4860:4860::8888",
                    "--ips-file",
                    str(path),
                    "--max-charge",
                    "0.02",
                    "--timeout",
                    "120",
                    "--dry-run",
                ],
            ]
            outputs = []
            for cmd in commands:
                result = subprocess.run(
                    cmd, cwd=ROOT, text=True, capture_output=True, check=True
                )
                outputs.append(json.loads(result.stdout))
        py_payload, node_payload = outputs
        self.assertEqual(py_payload, node_payload)
        self.assertEqual(
            [item["input"] for item in py_payload["requests"]],
            [
                {"ipAddress": "2001:4860:4860::8888", "maxResults": 1},
                {"ipAddress": "8.8.8.8", "maxResults": 1},
                {"ipAddress": "1.1.1.1", "maxResults": 1},
            ],
        )
        self.assertAlmostEqual(py_payload["max_total_charge_usd"], 0.01998, places=6)
        self.assertAlmostEqual(
            py_payload["max_charge_per_run_usd"], 0.00666, places=6
        )
        self.assertAlmostEqual(
            py_payload["estimated_max_charge_usd"], 0.00915, places=6
        )
        self.assertEqual(py_payload["estimated_max_rows"], 3)
        for request in py_payload["requests"]:
            self.assertIn("maxTotalChargeUsd=0.00666", request["url"])
            self.assertIn("timeout=120", request["url"])
            self.assertIn("memory=512", request["url"])

    def test_cli_dry_run_matches_python_and_node(self) -> None:
        args = [
            "--ip",
            "8.8.8.8",
            "--ip",
            "1.1.1.1",
            "--ip",
            "192.0.2.1",
            "--dry-run",
        ]
        py = subprocess.run(
            [sys.executable, "python/shodan_internetdb_cli.py", *args],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=True,
        )
        node = subprocess.run(
            ["node", "node/shodan_internetdb_cli.mjs", *args],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=True,
        )
        py_payload = json.loads(py.stdout)
        node_payload = json.loads(node.stdout)
        self.assertEqual(py_payload, node_payload)
        self.assertEqual(len(py_payload["requests"]), 3)
        self.assertEqual(
            [item["input"]["ipAddress"] for item in py_payload["requests"]],
            ["8.8.8.8", "1.1.1.1", "192.0.2.1"],
        )
        self.assertAlmostEqual(py_payload["max_total_charge_usd"], 0.00915, places=6)
        self.assertAlmostEqual(
            py_payload["estimated_max_charge_usd"], 0.00915, places=6
        )
        self.assertEqual(py_payload["estimated_max_rows"], 3)

    def test_cli_default_dry_run_and_errors(self) -> None:
        for cmd in (
            [sys.executable, "python/shodan_internetdb_cli.py", "--dry-run"],
            ["node", "node/shodan_internetdb_cli.mjs", "--dry-run"],
        ):
            result = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=True)
            payload = json.loads(result.stdout)
            self.assertEqual(len(payload["requests"]), 1)
            self.assertEqual(
                payload["requests"][0]["input"],
                {"ipAddress": "8.8.8.8", "maxResults": 1},
            )
            self.assertAlmostEqual(payload["max_total_charge_usd"], 0.00305, places=6)
            self.assertAlmostEqual(payload["max_charge_per_run_usd"], 0.00305, places=6)
            self.assertEqual(payload["estimated_max_rows"], 1)
            self.assertIn("memory=512", payload["requests"][0]["url"])
        for cmd in (
            [sys.executable, "python/shodan_internetdb_cli.py", "--ip", "  ", "--dry-run"],
            ["node", "node/shodan_internetdb_cli.mjs", "--ip", "  ", "--dry-run"],
        ):
            result = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=True)
            self.assertEqual(
                json.loads(result.stdout)["requests"][0]["input"],
                {"ipAddress": "8.8.8.8", "maxResults": 1},
            )
        for cmd in (
            [sys.executable, "python/shodan_internetdb_cli.py", "--memory", "2048", "--dry-run"],
            ["node", "node/shodan_internetdb_cli.mjs", "--memory", "2048", "--dry-run"],
            [sys.executable, "python/shodan_internetdb_cli.py", "--max-charge", "0", "--dry-run"],
            ["node", "node/shodan_internetdb_cli.mjs", "--max-charge", "0", "--dry-run"],
            [sys.executable, "python/shodan_internetdb_cli.py", "--ips-file", "/nonexistent/ips.txt", "--dry-run"],
            ["node", "node/shodan_internetdb_cli.mjs", "--ips-file", "/nonexistent/ips.txt", "--dry-run"],
            [sys.executable, "python/shodan_internetdb_cli.py", "--ip", "not-an-ip", "--dry-run"],
            ["node", "node/shodan_internetdb_cli.mjs", "--ip", "not-an-ip", "--dry-run"],
            [sys.executable, "python/shodan_internetdb_cli.py", "--ip", "192.0.2.1/24", "--dry-run"],
            ["node", "node/shodan_internetdb_cli.mjs", "--ip", "192.0.2.1/24", "--dry-run"],
        ):
            result = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("Input error", result.stderr)
        env = {key: value for key, value in os.environ.items() if key != "APIFY_TOKEN"}
        for cmd in (
            [sys.executable, "python/shodan_internetdb_cli.py"],
            ["node", "node/shodan_internetdb_cli.mjs"],
        ):
            result = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Missing APIFY_TOKEN", result.stderr)

    def test_sample_output_and_snapshot_contract(self) -> None:
        self.assertEqual(
            json.loads((ROOT / "examples/sample-input.json").read_text(encoding="utf-8")),
            SAMPLE_REQUEST,
        )
        self.assertEqual(len(SAMPLE), 3)
        self.assertEqual(
            [row["ip_address"] for row in SAMPLE],
            ["8.8.8.8", "1.1.1.1", "192.0.2.1"],
        )
        self.assertEqual(SAMPLE[0]["ports"], [53, 443])
        self.assertEqual(
            SAMPLE[0]["hostnames"],
            ["dns.google", "ams-admin-auth.shimizu-group.co.jp"],
        )
        self.assertEqual(SAMPLE[0]["tags"], ["pqc"])
        self.assertIsNone(SAMPLE[0]["vulnerabilities"])
        self.assertIsNone(SAMPLE[0]["cpes"])
        self.assertEqual(
            SAMPLE[1]["ports"], [53, 80, 443, 2082, 2087, 2095, 8080]
        )
        self.assertEqual(SAMPLE[1]["cpes"], ["cpe:/a:cloudflare:cloudflare"])
        self.assertEqual(SAMPLE[1]["tags"], ["http3", "pqc"])
        self.assertTrue(SAMPLE[2]["has_error"])
        self.assertEqual(SAMPLE[2]["error_count"], 1)
        self.assertIn("sgeQlrLt3YHArujMR", SAMPLE[2]["error"])
        snapshot = json.loads(
            (ROOT / "schema/actor-snapshot.json").read_text(encoding="utf-8")
        )
        self.assertEqual(snapshot["actor"]["id"], "VXFrLZAGyoS4kz5Bo")
        self.assertEqual(
            snapshot["actor"]["fullName"],
            "benthepythondev/shodan-internetdb-scraper",
        )
        self.assertEqual(snapshot["actor"]["title"], "Shodan Internetdb Scraper")
        self.assertAlmostEqual(
            snapshot["pricing"]["apify-actor-start"]["FREE"], 0.00005, places=7
        )
        self.assertAlmostEqual(
            snapshot["pricing"]["apify-actor-start"]["DIAMOND"], 0.000035, places=7
        )
        self.assertAlmostEqual(
            snapshot["pricing"]["apify-default-dataset-item"]["FREE"], 0.003, places=7
        )
        self.assertAlmostEqual(
            snapshot["pricing"]["apify-default-dataset-item"]["GOLD"], 0.0024, places=7
        )
        self.assertEqual(
            set(snapshot["pricing"]["apify-default-dataset-item"]),
            {"FREE", "BRONZE", "SILVER", "GOLD", "PLATINUM", "DIAMOND"},
        )
        self.assertAlmostEqual(
            snapshot["pricing"]["apify-default-dataset-item"]["DIAMOND"], 0.0021, places=7
        )
        self.assertEqual(snapshot["storeOffer"], "from $2.40 / 1,000 results")
        self.assertEqual(snapshot["source"]["resultsPerRun"], 1)
        self.assertEqual(snapshot["source"]["requestTimeoutSecs"], 90)
        self.assertEqual(
            snapshot["source"]["riskyPorts"],
            [21, 23, 445, 1433, 3389, 3306, 5432, 5900, 6379, 9200, 11211, 27017],
        )
        self.assertEqual(snapshot["defaultRunOptions"]["memoryMbytes"], 512)
        self.assertEqual(snapshot["defaultRunOptions"]["timeoutSecs"], 300)
        self.assertEqual(
            snapshot["sampleRuns"]["8.8.8.8"]["runId"], "zRbmq04Q2aG7oIVBa"
        )
        self.assertEqual(
            snapshot["sampleRuns"]["8.8.8.8"]["datasetId"], "ti1QlrtuH8rsMDWQl"
        )
        self.assertEqual(
            snapshot["sampleRuns"]["1.1.1.1"]["runId"], "KTJ4ffzAOqfglMbLF"
        )
        self.assertEqual(
            snapshot["sampleRuns"]["1.1.1.1"]["datasetId"], "c2pLNHtNnTGhWMEdi"
        )
        self.assertEqual(
            snapshot["sampleRuns"]["192.0.2.1"]["runId"], "sgeQlrLt3YHArujMR"
        )
        self.assertEqual(snapshot["sampleRuns"]["192.0.2.1"]["status"], "FAILED")
        self.assertEqual(
            snapshot["sampleRuns"]["8.8.8.8"]["buildNumber"], "1.0.1"
        )
        self.assertEqual(snapshot["verifiedAt"], "2026-12-17")

    def test_schema_copies_are_valid(self) -> None:
        input_schema = json.loads(
            (ROOT / "schema/input-schema.json").read_text(encoding="utf-8")
        )
        properties = input_schema["properties"]
        self.assertEqual(properties["ipAddress"]["default"], "8.8.8.8")
        self.assertEqual(properties["ipAddress"]["prefill"], "8.8.8.8")
        self.assertEqual(properties["maxResults"]["default"], 3)
        self.assertEqual(properties["maxResults"]["prefill"], 3)
        self.assertEqual(properties["maxResults"]["minimum"], 1)
        self.assertEqual(properties["maxResults"]["maximum"], 1000)
        self.assertEqual(input_schema["required"], [])
        dataset_schema = json.loads(
            (ROOT / "schema/dataset-schema.json").read_text(encoding="utf-8")
        )
        self.assertIn("overview", dataset_schema["views"])
        self.assertIn(
            "ip_address",
            dataset_schema["views"]["overview"]["transformation"]["fields"],
        )
        output_schema = json.loads(
            (ROOT / "schema/output-schema.json").read_text(encoding="utf-8")
        )
        self.assertIn("results", output_schema["properties"])

    def test_readme_and_skill_contract(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in (
            "https://apify.com/benthepythondev/shodan-internetdb-scraper",
            "python/shodan_internetdb_cli.py",
            "node/shodan_internetdb_cli.mjs",
            "maxTotalChargeUsd",
            "ipAddress",
            "ports",
            "hostnames",
            "vulnerabilities",
            "cpes",
            "tags",
            "risky_ports",
            "web_ports",
            "0.00305",
            "0.00915",
            "3.05",
            "zRbmq04Q2aG7oIVBa",
            "KTJ4ffzAOqfglMbLF",
            "sgeQlrLt3YHArujMR",
            "8.8.8.8",
            "1.1.1.1",
            "192.0.2.1",
            "IPv6",
            "run-failed",
        ):
            self.assertIn(needle, readme)
        skill = (
            ROOT / "skills/shodan-internetdb-scraper-starter/SKILL.md"
        ).read_text(encoding="utf-8")
        self.assertTrue(skill.startswith("---\nname: shodan-internetdb-scraper-starter\n"))
        for needle in ("ipAddress", "risky_ports", "0.00305", "zRbmq04Q2aG7oIVBa"):
            self.assertIn(needle, skill)
        llms = (ROOT / "llms.txt").read_text(encoding="utf-8")
        for needle in (
            "Shodan InternetDB",
            "ipAddress",
            "ports",
            "risky_ports",
            "0.00305",
            "zRbmq04Q2aG7oIVBa",
            "shodan-internetdb-scraper",
        ):
            self.assertIn(needle, llms)


if __name__ == "__main__":
    unittest.main()
