---
name: shodan-internetdb-scraper-starter
description: Inspect IPv4 and IPv6 hosts with the Shodan InternetDB Scraper Apify Actor. Returns JSON rows with ip_address, ports, hostnames, vulnerabilities, cpes, tags, source and scraped_at plus starter error, has_error, ip_version, port_count, has_ports, risky_ports, risky_port_count, has_risky_ports, web_ports, web_port_count, has_web_ports, hostname_count, cpe_count, tag_count, vulnerability_count, has_vulnerabilities, is_cloud, has_self_signed and run totals. Use for bulk IP exposure lookups, open port inventories, CVE triage, CSV exports and agent workflows in Python or Node.js. Only a free Apify token is needed; InternetDB takes no API key.
---

# Shodan InternetDB Scraper Starter

## What this skill does

This skill runs the public [Shodan InternetDB Scraper Apify Actor](https://apify.com/benthepythondev/shodan-internetdb-scraper) for one or many IPv4 and IPv6 addresses and returns one structured row per IP with `ip_address`, `ports`, `hostnames`, `vulnerabilities`, `cpes`, `tags`, `source` and `scraped_at`, plus starter fields `error`, `has_error`, `ip_version`, `port_count`, `has_ports`, `risky_ports`, `risky_port_count`, `has_risky_ports`, `web_ports`, `web_port_count`, `has_web_ports`, `hostname_count`, `cpe_count`, `tag_count`, `vulnerability_count`, `has_vulnerabilities`, `is_cloud`, `has_self_signed`, `records_returned`, `unique_ips`, `resolved_count`, `error_count`, `total_ports`, `unique_port_count`, `risky_ip_count`, `total_vulnerabilities`, `vulnerable_ip_count`, `cloud_ip_count`, `max_port_count`, `ipv4_count` and `ipv6_count`. Only a free Apify token is needed.

Use it when a task asks to check open ports for a list of IPs, collect Shodan InternetDB data for IPv4 or IPv6 hosts, flag hosts with exposed remote administration, database or cache ports, list CVE identifiers reported by InternetDB, export an IP exposure table to CSV, or build an automated IP monitoring script against the Apify API. The Actor queries `https://internetdb.shodan.io/{ipAddress}`, maps `ip` to `ip_address` and `vulns` to `vulnerabilities`, retries transient HTTP errors up to four times and saves one record per run. It does not scan ports live, resolve DNS, fetch web pages or call the paid Shodan API.

## Setup

1. Get an Apify API token from [Apify Console](https://console.apify.com/settings/integrations) and export it as `APIFY_TOKEN`.
2. Run the bundled starter from this repository:

```bash
python3 python/shodan_internetdb_cli.py --ip 8.8.8.8 --ip 1.1.1.1 --output hosts.json --csv hosts.csv
```

3. Or call the Actor directly for one IP:

```bash
curl -sS -X POST "https://api.apify.com/v2/acts/benthepythondev~shodan-internetdb-scraper/run-sync-get-dataset-items?maxTotalChargeUsd=0.00305&memory=512" \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ipAddress":"8.8.8.8","maxResults":1}'
```

4. Or use the Node.js client with the same flags:

```bash
node node/shodan_internetdb_cli.mjs --ips-file ips.txt --output hosts.json --csv hosts.csv
```

## Inputs

| Field | Type | Notes |
| --- | --- | --- |
| `ipAddress` | string | IPv4 or IPv6 address to inspect. Default and prefill: `8.8.8.8`. The Actor schema describes it as a public IPv4 address; live probes also showed IPv6 responses. |
| `maxResults` | integer | Maximum records saved to the dataset, 1 to 1,000. Default and prefill: 3. The upstream endpoint returns one JSON object for one IP, so the Actor saves at most one row and the starter sends `maxResults: 1`. |

The CLI also accepts repeatable `--ip`, `--ips-file` (one IP per line, blank lines and `#` comments ignored), `--max-charge` (total ceiling across all runs, split per run and floored to 5 decimals), `--timeout`, `--memory` (512 to 1024), `--token`, `--output`, `--csv` and `--dry-run`. The CLI validates every IP as IPv4 or IPv6, deduplicates the list in input order and caps a single invocation at 1,000 IPs.

## Output fields

| Field | Meaning |
| --- | --- |
| `ip_address` | IP address returned by Shodan InternetDB; the requested IP on an error row. |
| `ports` | Open TCP ports reported for the host, or null. |
| `hostnames` | Hostnames associated with the IP, or null. |
| `vulnerabilities` | CVE identifiers from the InternetDB `vulns` list, or null. |
| `cpes` | CPE software fingerprints, or null. |
| `tags` | Tags such as `cloud`, `self-signed`, `pqc` or `http3`, or null. |
| `source` | Always `Shodan InternetDB`. |
| `scraped_at` | ISO 8601 UTC timestamp from the Actor, or null on an error row. |
| `error` | Error text on an error row, otherwise null. |
| `has_error` | True when `error` is non-empty. |
| `ip_version` | `ipv4` or `ipv6` from `ip_address`, or null. |
| `port_count` | Number of open ports in `ports`. |
| `has_ports` | True when `port_count` is greater than 0. |
| `risky_ports` | Intersection of `ports` with 21, 23, 445, 1433, 3389, 3306, 5432, 5900, 6379, 9200, 11211 and 27017. |
| `risky_port_count` | Number of ports in `risky_ports`. |
| `has_risky_ports` | True when `risky_port_count` is greater than 0. |
| `web_ports` | Intersection of `ports` with 80, 443, 8080 and 8443. |
| `web_port_count` | Number of ports in `web_ports`. |
| `has_web_ports` | True when `web_port_count` is greater than 0. |
| `hostname_count` | Number of hostnames in `hostnames`. |
| `cpe_count` | Number of CPE fingerprints in `cpes`. |
| `tag_count` | Number of tags in `tags`. |
| `vulnerability_count` | Number of CVE identifiers in `vulnerabilities`. |
| `has_vulnerabilities` | True when `vulnerability_count` is greater than 0. |
| `is_cloud` | True when `tags` contains `cloud` after lowercasing. |
| `has_self_signed` | True when `tags` contains `self-signed` after lowercasing. |
| `records_returned` | Rows returned in the run. |
| `unique_ips` | Distinct non-empty `ip_address` values. |
| `resolved_count` | Rows where `has_error` is false. |
| `error_count` | Rows where `has_error` is true. |
| `total_ports` | Sum of `port_count` across rows. |
| `unique_port_count` | Distinct port numbers across every row. |
| `risky_ip_count` | Rows where `has_risky_ports` is true. |
| `total_vulnerabilities` | Sum of `vulnerability_count` across rows. |
| `vulnerable_ip_count` | Rows where `has_vulnerabilities` is true. |
| `cloud_ip_count` | Rows where `is_cloud` is true. |
| `max_port_count` | Highest `port_count` in the run. |
| `ipv4_count` | Rows with `ip_version` equal to `ipv4`. |
| `ipv6_count` | Rows with `ip_version` equal to `ipv6`. |

## Cost rule

The Free Apify plan charges $0.003 per result ($3.00 per 1,000 results) plus a $0.00005 Actor Start event per GB of memory with a minimum of one event. Bronze pays $0.0027 per result and $0.000045 per start event, Silver $0.00255 and $0.0000425, Gold $0.0024 ($2.40 per 1,000 from the Store page) and $0.00004, Platinum $0.00225 and $0.0000375, Diamond $0.0021 and $0.000035. The starter computes `maxTotalChargeUsd` as `ceil(memory / 1024) * $0.00005 + 1 * $0.003` per IP run, sends `memory=512` so the start event is charged once, and prints every request with `--dry-run` before spending. One IP caps at `$0.00305`; three IPs cap at `$0.00915`; 1,000 IPs cap at `$3.05`. Live default run options are 512 MB and 300 seconds.

## Limits and data quirks

The Actor accepts one `ipAddress` per run and saves at most one record, so `maxResults` above 1 has no effect. The starter sends one sequential run per unique IP, capped at 1,000 IPs per invocation, and observed runs take about 3 to 4 seconds each. HTTP 404 from InternetDB (`{"detail":"No information available"}`) is not retried, the Actor run finishes FAILED and the run-sync API returns HTTP 400 `run-failed`; the starter turns that into a row with `error`, `has_error: true` and null lists while other IPs keep running. A failed run still charged one `apify-actor-start` event in the observed `192.0.2.1` run. The Actor retries HTTP 408, 425, 429, 500, 502, 503, 504 and network errors up to four times with 2, 4, 6 and 8 second backoff and uses a 90 second request timeout. InternetDB data can lag live services and hostnames can reflect shared reverse DNS on cloud addresses. The Actor does not scan ports live, resolve DNS, fetch bodies or inspect TLS.

## Data rights

The IP addresses in the input are sent to the Apify Actor, which queries the public Shodan InternetDB endpoint and returns public fields. Only submit IP addresses you own or are authorized to assess, and respect Shodan's terms and applicable law. Keep the run ID, dataset ID, build ID and observation time with reused rows. The starter stores nothing beyond the files you ask it to write. This is an independent MIT-licensed starter, not an official Apify or Shodan product.

## Files

- `python/shodan_internetdb_cli.py` and `node/shodan_internetdb_cli.mjs`: zero-dependency CLIs with `--ip`, `--ips-file`, `--max-charge`, `--timeout`, `--memory`, `--dry-run`, `--output` and `--csv`
- `examples/sample-input.json` and `examples/sample-output.json`: three-IP input and three rows from live runs `zRbmq04Q2aG7oIVBa`, `KTJ4ffzAOqfglMbLF` and `sgeQlrLt3YHArujMR`
- `docs/starter-research.md`: live pricing, adjacent listings, source behavior, customer voice and verification notes
- `schema/`: input, dataset, output and actor snapshot JSON
- `llms.txt`: compact repository map
