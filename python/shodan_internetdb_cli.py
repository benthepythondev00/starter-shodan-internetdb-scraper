#!/usr/bin/env python3
"""Zero-dependency CLI starter for the Shodan InternetDB Apify Actor.

Usage:
    export APIFY_TOKEN="apify_api_..."
    python3 python/shodan_internetdb_cli.py
    python3 python/shodan_internetdb_cli.py --ip 8.8.8.8 --ip 1.1.1.1
    python3 python/shodan_internetdb_cli.py --ips-file ips.txt
    python3 python/shodan_internetdb_cli.py --output hosts.json --csv hosts.csv
    python3 python/shodan_internetdb_cli.py --dry-run
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import math
import os
import re
import sys
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ACTOR_ID = "benthepythondev~shodan-internetdb-scraper"
API_BASE = "https://api.apify.com/v2"
PRODUCT_URL = "https://apify.com/benthepythondev/shodan-internetdb-scraper"
TOKEN_URL = "https://console.apify.com/settings/integrations"
DEFAULT_IP = "8.8.8.8"
MAX_IPS = 1000
START_EVENT_USD = 0.00005
RESULT_EVENT_USD = 0.003
RESULTS_PER_RUN = 1
DEFAULT_MEMORY_MB = 512
MIN_MEMORY_MB = 512
MAX_MEMORY_MB = 1024
MAX_RESULTS = 1
SOURCE_NAME = "Shodan InternetDB"
RISKY_PORTS = (21, 23, 445, 1433, 3389, 3306, 5432, 5900, 6379, 9200, 11211, 27017)
WEB_PORTS = (80, 443, 8080, 8443)

ACTOR_FIELDS = [
    "ip_address",
    "ports",
    "hostnames",
    "vulnerabilities",
    "cpes",
    "tags",
    "source",
    "scraped_at",
]

DERIVED_FIELDS = [
    "error",
    "has_error",
    "ip_version",
    "port_count",
    "has_ports",
    "risky_ports",
    "risky_port_count",
    "has_risky_ports",
    "web_ports",
    "web_port_count",
    "has_web_ports",
    "hostname_count",
    "cpe_count",
    "tag_count",
    "vulnerability_count",
    "has_vulnerabilities",
    "is_cloud",
    "has_self_signed",
    "records_returned",
    "unique_ips",
    "resolved_count",
    "error_count",
    "total_ports",
    "unique_port_count",
    "risky_ip_count",
    "total_vulnerabilities",
    "vulnerable_ip_count",
    "cloud_ip_count",
    "max_port_count",
    "ipv4_count",
    "ipv6_count",
]

CSV_COLUMNS = ACTOR_FIELDS + DERIVED_FIELDS


class ActorRunFailed(RuntimeError):
    """An Apify Actor run failed for one IP, for example when InternetDB has no record."""


def clean_ips(ips: Any = None) -> List[str]:
    """Trim, deduplicate and cap IP addresses, keeping their input order."""
    if ips is None:
        return []
    items = ips if isinstance(ips, (list, tuple)) else [ips]
    out: List[str] = []
    for item in items:
        if item is None:
            continue
        raw = str(item).strip()
        if not raw:
            continue
        if raw not in out:
            out.append(raw)
    return out[:MAX_IPS]


def ip_version(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    return "ipv4" if address.version == 4 else "ipv6"


def parse_int_strict(value: Any, fallback: int) -> int:
    if isinstance(value, bool):
        return fallback
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"[+-]?\d+", value.strip()):
        return int(value.strip())
    return fallback


def build_input(ip: Any = DEFAULT_IP) -> Dict[str, Any]:
    """Build the Actor input object, keeping only values the input schema accepts."""
    cleaned = clean_ips([ip])
    chosen = cleaned[0] if cleaned else DEFAULT_IP
    return {"ipAddress": chosen, "maxResults": MAX_RESULTS}


def start_events(memory_mb: int = DEFAULT_MEMORY_MB) -> int:
    return max(1, math.ceil(int(memory_mb) / 1024))


def per_run_cap(memory_mb: int = DEFAULT_MEMORY_MB) -> float:
    """Worst-case Free-plan charge for one IP run: one start event plus one result."""
    return round(
        start_events(memory_mb) * START_EVENT_USD + RESULTS_PER_RUN * RESULT_EVENT_USD,
        6,
    )


def estimate_cap(ips: Any, memory_mb: int = DEFAULT_MEMORY_MB) -> float:
    """Worst-case Free-plan charge across all runs: one run per IP."""
    count = len(clean_ips(ips)) or 1
    return round(count * per_run_cap(memory_mb), 6)


def charge_per_run(
    total_max_charge: Optional[float],
    count: int,
    memory_mb: int = DEFAULT_MEMORY_MB,
) -> float:
    """Per-run cap. A total ceiling is split evenly and floored to 5 decimals."""
    if total_max_charge is None:
        return per_run_cap(memory_mb)
    runs = max(1, int(count))
    return math.floor((float(total_max_charge) / runs) * 1e5 + 1e-9) / 1e5


def build_run_url(
    max_charge_usd: Optional[float] = None,
    timeout_secs: Optional[int] = None,
    memory_mb: Optional[int] = None,
    api_base: str = API_BASE,
) -> str:
    params: Dict[str, Any] = {}
    if max_charge_usd is not None:
        params["maxTotalChargeUsd"] = f"{float(max_charge_usd):.5f}"
    if timeout_secs is not None:
        params["timeout"] = int(timeout_secs)
    if memory_mb is not None:
        params["memory"] = int(memory_mb)
    query = f"?{urlencode(params)}" if params else ""
    return f"{api_base}/acts/{ACTOR_ID}/run-sync-get-dataset-items{query}"


def list_value(value: Any) -> List[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def int_ports(value: Any) -> List[int]:
    out: List[int] = []
    for item in list_value(value):
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            out.append(item)
        elif isinstance(item, str) and re.fullmatch(r"[+-]?\d+", item.strip()):
            out.append(int(item.strip()))
    return out


def risky_ports_for(ports: List[int]) -> List[int]:
    return sorted({port for port in ports if port in RISKY_PORTS})


def web_ports_for(ports: List[int]) -> List[int]:
    return sorted({port for port in ports if port in WEB_PORTS})


def error_row(ip: str, message: str) -> Dict[str, Any]:
    return {
        "ip_address": ip,
        "ports": None,
        "hostnames": None,
        "vulnerabilities": None,
        "cpes": None,
        "tags": None,
        "source": SOURCE_NAME,
        "scraped_at": None,
        "error": message,
    }


def _row_fields(row: Dict[str, Any]) -> Dict[str, Any]:
    ports = int_ports(row.get("ports"))
    risky = risky_ports_for(ports)
    web = web_ports_for(ports)
    hostnames = list_value(row.get("hostnames"))
    cpes = list_value(row.get("cpes"))
    tags = list_value(row.get("tags"))
    vulnerabilities = list_value(row.get("vulnerabilities"))
    lowered_tags = {str(tag).strip().lower() for tag in tags}
    error = row.get("error")
    if error is not None and (not isinstance(error, str) or not error.strip()):
        error = None
    has_error = isinstance(error, str) and bool(error.strip())
    return {
        "error": error,
        "has_error": has_error,
        "ip_version": ip_version(row.get("ip_address")),
        "port_count": len(ports),
        "has_ports": len(ports) > 0,
        "risky_ports": risky,
        "risky_port_count": len(risky),
        "has_risky_ports": len(risky) > 0,
        "web_ports": web,
        "web_port_count": len(web),
        "has_web_ports": len(web) > 0,
        "hostname_count": len(hostnames),
        "cpe_count": len(cpes),
        "tag_count": len(tags),
        "vulnerability_count": len(vulnerabilities),
        "has_vulnerabilities": len(vulnerabilities) > 0,
        "is_cloud": "cloud" in lowered_tags,
        "has_self_signed": "self-signed" in lowered_tags,
    }


def run_stats(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    ips = {
        str(row.get("ip_address") or "").strip()
        for row in rows
        if str(row.get("ip_address") or "").strip()
    }
    all_ports = set()
    for row in rows:
        for port in int_ports(row.get("ports")):
            all_ports.add(port)
    return {
        "records_returned": len(rows),
        "unique_ips": len(ips),
        "resolved_count": sum(1 for row in rows if row.get("has_error") is False),
        "error_count": sum(1 for row in rows if row.get("has_error") is True),
        "total_ports": sum(parse_int_strict(row.get("port_count"), 0) for row in rows),
        "unique_port_count": len(all_ports),
        "risky_ip_count": sum(1 for row in rows if row.get("has_risky_ports") is True),
        "total_vulnerabilities": sum(
            parse_int_strict(row.get("vulnerability_count"), 0) for row in rows
        ),
        "vulnerable_ip_count": sum(
            1 for row in rows if row.get("has_vulnerabilities") is True
        ),
        "cloud_ip_count": sum(1 for row in rows if row.get("is_cloud") is True),
        "max_port_count": max(
            (parse_int_strict(row.get("port_count"), 0) for row in rows),
            default=0,
        ),
        "ipv4_count": sum(1 for row in rows if row.get("ip_version") == "ipv4"),
        "ipv6_count": sum(1 for row in rows if row.get("ip_version") == "ipv6"),
    }


def normalize_rows(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Keep every Actor field, add derived fields and run totals."""
    normalized: List[Dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        normalized.append({**row, **_row_fields(row)})
    stats = run_stats(normalized)
    return [{**row, **stats} for row in normalized]


def normalize_row(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    rows = normalize_rows([row])
    return rows[0] if rows else None


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        if any(isinstance(item, (dict, list, tuple)) for item in value):
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        return "; ".join(_csv_cell(item) for item in value if item is not None)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return str(value)


def write_csv(rows: List[Dict[str, Any]], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(CSV_COLUMNS)
        for row in rows:
            writer.writerow([_csv_cell(row.get(column)) for column in CSV_COLUMNS])


def read_ips_file(path: str) -> List[str]:
    out: List[str] = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            out.append(text)
    return out


def fetch(
    ip: str,
    token: str,
    max_charge_usd: Optional[float] = None,
    timeout_secs: Optional[int] = None,
    memory_mb: Optional[int] = None,
) -> List[Dict[str, Any]]:
    url = build_run_url(
        max_charge_usd=max_charge_usd,
        timeout_secs=timeout_secs,
        memory_mb=memory_mb,
    )
    body = json.dumps(build_input(ip)).encode("utf-8")
    request = Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "starter-shodan-internetdb-scraper/1.0",
        },
    )
    try:
        with urlopen(request, timeout=900) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        error_type = None
        message = None
        try:
            detail = json.loads(raw)
            error = detail.get("error") if isinstance(detail, dict) else None
            if isinstance(error, dict):
                error_type = error.get("type")
                message = error.get("message")
        except ValueError:
            pass
        if exc.code == 400 and error_type == "run-failed":
            raise ActorRunFailed(message or raw[:500]) from exc
        detail_text = message or raw[:500]
        raise RuntimeError(f"Apify API returned HTTP {exc.code}: {detail_text}") from exc
    except URLError as exc:
        raise RuntimeError(f"Could not reach the Apify API: {exc.reason}") from exc
    if not isinstance(payload, list):
        raise RuntimeError(f"Unexpected response from the Apify API: {str(payload)[:500]}")
    return payload


def run_all(
    ips: List[str],
    token: str,
    max_charge_usd: Optional[float] = None,
    timeout_secs: Optional[int] = None,
    memory_mb: int = DEFAULT_MEMORY_MB,
) -> List[Dict[str, Any]]:
    per_run = charge_per_run(max_charge_usd, len(ips), memory_mb)
    rows: List[Dict[str, Any]] = []
    for ip in ips:
        try:
            rows.extend(fetch(ip, token, per_run, timeout_secs, memory_mb))
        except ActorRunFailed as exc:
            rows.append(error_row(ip, str(exc)))
    return rows


def summarize(rows: List[Dict[str, Any]]) -> str:
    if not rows:
        return "0 IP records returned"
    stats = run_stats(rows)
    return (
        f"{stats['records_returned']} IP record(s), "
        f"{stats['resolved_count']} resolved, "
        f"{stats['error_count']} error(s), "
        f"{stats['total_vulnerabilities']} vulnerability match(es)"
    )


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inspect IPv4 and IPv6 hosts with the Shodan InternetDB Apify Actor.",
        epilog=f"Actor page: {PRODUCT_URL}",
    )
    parser.add_argument(
        "--ip",
        action="append",
        default=None,
        help=f"IPv4 or IPv6 address to inspect; repeat for up to {MAX_IPS} IPs (default {DEFAULT_IP})",
    )
    parser.add_argument(
        "--ips-file",
        default=None,
        help="Read IP addresses from a text file, one per line, ignoring blank lines and # comments",
    )
    parser.add_argument(
        "--max-charge",
        type=float,
        default=None,
        help="Total Apify maxTotalChargeUsd ceiling across all runs; defaults to the computed worst case",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Apify run timeout in seconds per IP run",
    )
    parser.add_argument(
        "--memory",
        type=int,
        default=DEFAULT_MEMORY_MB,
        help=f"Apify run memory in MB, {MIN_MEMORY_MB}-{MAX_MEMORY_MB} (default {DEFAULT_MEMORY_MB})",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Apify token (default: APIFY_TOKEN environment variable)",
    )
    parser.add_argument("--output", default=None, help="Write the full JSON rows to this file")
    parser.add_argument("--csv", dest="csv_path", default=None, help="Write a flat CSV to this file")
    parser.add_argument("--dry-run", action="store_true", help="Print the requests without calling Apify")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.memory < MIN_MEMORY_MB or args.memory > MAX_MEMORY_MB:
        print(
            f"Input error: --memory must be between {MIN_MEMORY_MB} and {MAX_MEMORY_MB}",
            file=sys.stderr,
        )
        return 2
    raw_ips = list(args.ip or [])
    if args.ips_file:
        try:
            raw_ips.extend(read_ips_file(args.ips_file))
        except OSError as exc:
            print(f"Input error: could not read --ips-file: {exc}", file=sys.stderr)
            return 2
    ips = clean_ips(raw_ips)
    if not ips:
        ips = [DEFAULT_IP]
    for ip in ips:
        if ip_version(ip) is None:
            print(
                f"Input error: {ip!r} is not a valid IPv4 or IPv6 address",
                file=sys.stderr,
            )
            return 2
    if args.max_charge is not None and args.max_charge <= 0:
        print("Input error: --max-charge must be greater than 0", file=sys.stderr)
        return 2
    computed_cap = estimate_cap(ips, args.memory)
    per_run = charge_per_run(args.max_charge, len(ips), args.memory)
    if per_run <= 0:
        print("Input error: --max-charge is too small for the requested IP count", file=sys.stderr)
        return 2
    effective_total = round(per_run * len(ips), 6)
    requests = [
        {
            "url": build_run_url(
                max_charge_usd=per_run,
                timeout_secs=args.timeout,
                memory_mb=args.memory,
            ),
            "input": build_input(ip),
        }
        for ip in ips
    ]
    if args.dry_run:
        print(
            json.dumps(
                {
                    "requests": requests,
                    "max_total_charge_usd": effective_total,
                    "max_charge_per_run_usd": per_run,
                    "estimated_max_charge_usd": computed_cap,
                    "estimated_max_rows": len(ips),
                },
                indent=2,
            )
        )
        return 0
    token = args.token or os.environ.get("APIFY_TOKEN", "")
    if not token:
        print(
            f"Missing APIFY_TOKEN. Get a free token at {TOKEN_URL} and export APIFY_TOKEN.",
            file=sys.stderr,
        )
        return 2
    try:
        rows = run_all(
            ips,
            token,
            max_charge_usd=args.max_charge,
            timeout_secs=args.timeout,
            memory_mb=args.memory,
        )
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    normalized = normalize_rows(rows)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump(normalized, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
    if args.csv_path:
        write_csv(normalized, args.csv_path)
    if args.output or args.csv_path:
        print(summarize(normalized), file=sys.stderr)
        if args.output:
            print(f"JSON: {args.output}", file=sys.stderr)
        if args.csv_path:
            print(f"CSV: {args.csv_path}", file=sys.stderr)
    else:
        print(json.dumps(normalized, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
