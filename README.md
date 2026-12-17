# Shodan InternetDB Scraper Starter: Python and Node.js CLI for Bulk IP Exposure Lookups

Inspect IPv4 and IPv6 hosts with the [Shodan InternetDB Scraper Apify Actor](https://apify.com/benthepythondev/shodan-internetdb-scraper) in one terminal command. Each row returns `ip_address`, `ports`, `hostnames`, `vulnerabilities`, `cpes`, `tags`, `source` and `scraped_at`, plus starter fields `error`, `has_error`, `ip_version`, `port_count`, `has_ports`, `risky_ports`, `risky_port_count`, `has_risky_ports`, `web_ports`, `web_port_count`, `has_web_ports`, `hostname_count`, `cpe_count`, `tag_count`, `vulnerability_count`, `has_vulnerabilities`, `is_cloud`, `has_self_signed` and run totals. Python 3.9+ and Node.js 18+ clients share the same flags and have no third-party dependencies. You need only a free Apify API token; the Shodan InternetDB endpoint itself is public and needs no key.

The Actor input is `{"ipAddress": "8.8.8.8", "maxResults": 1}`. On December 17, 2026 live run `zRbmq04Q2aG7oIVBa` (dataset `ti1QlrtuH8rsMDWQl`, build `1.0.1`, `TMm1cvsbBAJKWACzs`) returned one row for `8.8.8.8`: ports `[53, 443]`, hostnames `["dns.google", "ams-admin-auth.shimizu-group.co.jp"]`, `vulnerabilities: null`, `cpes: null`, tags `["pqc"]`. Live run `KTJ4ffzAOqfglMbLF` (dataset `c2pLNHtNnTGhWMEdi`) returned one row for `1.1.1.1`: ports `[53, 80, 443, 2082, 2087, 2095, 8080]`, hostnames `["wireless-webauth.nexworks.com", "one.one.one.one"]`, one CPE and tags `["http3", "pqc"]`. Live run `sgeQlrLt3YHArujMR` for `192.0.2.1` failed because Shodan InternetDB answered HTTP 404, and the run-sync API answered HTTP 400 `run-failed`; the starter turns that into an error row and continues with the other IPs. The Actor calls `https://internetdb.shodan.io/{ipAddress}` once per run, maps `ip` to `ip_address` and `vulns` to `vulnerabilities`, saves at most one record per run (so `maxResults` above 1 has no effect), and accepts IPv4 and IPv6 addresses.

Last verified: December 17, 2026 against live Actor `VXFrLZAGyoS4kz5Bo`, build `1.0.1` (`TMm1cvsbBAJKWACzs`), live runs `zRbmq04Q2aG7oIVBa`, `KTJ4ffzAOqfglMbLF` and `sgeQlrLt3YHArujMR`.

## Quick start

1. Create a free Apify account and copy an API token from [Apify Console - API and Integrations](https://console.apify.com/settings/integrations). The Free plan includes $5 of monthly platform usage.
2. Export the token in your shell:

```bash
export APIFY_TOKEN="apify_api_..."
```

3. Inspect the default IP with Python or Node.js:

```bash
python3 python/shodan_internetdb_cli.py
node node/shodan_internetdb_cli.mjs
```

4. Inspect three IPs and write JSON plus CSV:

```bash
python3 python/shodan_internetdb_cli.py --ip 8.8.8.8 --ip 1.1.1.1 --ip 192.0.2.1 --output hosts.json --csv hosts.csv
```

5. Preview every request and the worst-case charge without calling Apify or reading a token:

```bash
node node/shodan_internetdb_cli.mjs --ip 8.8.8.8 --ip 1.1.1.1 --ip 192.0.2.1 --dry-run
```

Both commands print a JSON array of IP rows. Add `--output hosts.json` to save the full rows or `--csv hosts.csv` to write a flat table for a spreadsheet, database or join. `--ips-file ips.txt` reads IP addresses from a text file, one per line, ignoring blank lines and lines that start with `#`; `--ip` values and file values are combined, deduplicated in input order and capped at 1,000 IPs per invocation.

The Actor schema has one `ipAddress` field, so the starter sends one Apify run per unique IP with `maxResults: 1`. A failed run for one IP (for example an IP that has no InternetDB record) becomes an error row and does not stop the remaining IPs.

### curl equivalent

```bash
curl -sS -X POST "https://api.apify.com/v2/acts/benthepythondev~shodan-internetdb-scraper/run-sync-get-dataset-items?maxTotalChargeUsd=0.00305&memory=512" \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ipAddress":"8.8.8.8","maxResults":1}'
```

For three IPs the starter sends three requests with `maxTotalChargeUsd=0.00305` each, for a total worst-case cap of `$0.00915`.

## What is included

| File | Purpose |
| --- | --- |
| `python/shodan_internetdb_cli.py` | Zero-dependency Python 3.9+ CLI for `run-sync-get-dataset-items`, with repeatable `--ip`, `--ips-file`, dry-run preview, computed per-run and total charge caps, error rows, JSON and CSV output |
| `node/shodan_internetdb_cli.mjs` | Zero-dependency Node.js 18+ ESM CLI with the same flags, validation, charge caps, error rows, dry-run output and CSV output |
| `examples/sample-input.json` | Ready input list for the three-IP sample |
| `examples/sample-output.json` | Three real rows from live runs `zRbmq04Q2aG7oIVBa`, `KTJ4ffzAOqfglMbLF` and `sgeQlrLt3YHArujMR` on December 17, 2026, plus starter derived fields |
| `tests/test_starter.py` | Offline unit tests for IP validation, cleaning and capping, cost caps, port helpers, derived fields, run totals, run-failed handling, CSV output, sample contracts and both CLIs in dry-run mode |
| `docs/starter-research.md` | Live pricing, adjacent listings, source behavior, customer voice, data rights and verification notes |
| `schema/input-schema.json` | Input schema copied from the Actor package |
| `schema/dataset-schema.json` | Dataset view schema copied from the Actor package |
| `schema/output-schema.json` | Output schema copied from the Actor package |
| `schema/actor-snapshot.json` | Live Actor identity, per-plan pricing, default run options and sample run snapshot |
| `skills/shodan-internetdb-scraper-starter/SKILL.md` | Agent Skill for coding assistants |
| `llms.txt` | Short machine-readable map for coding agents |

## CLI options

| Option | Python | Node.js | Description |
| --- | --- | --- | --- |
| IP | `--ip 8.8.8.8` | `--ip 8.8.8.8` | IPv4 or IPv6 address to inspect. Repeat for up to 1,000 IPs. When omitted with no file, the default `8.8.8.8` is used. |
| IPs file | `--ips-file ips.txt` | `--ips-file ips.txt` | Read IP addresses from a text file, one per line, ignoring blank lines and `#` comments. Combined with `--ip`, then deduplicated in order and capped at 1,000. |
| Spending cap | `--max-charge 0.02` | `--max-charge 0.02` | Total Apify `maxTotalChargeUsd` ceiling across all runs. Split evenly per run and floored to 5 decimals. Default: computed worst case per run. |
| Timeout | `--timeout 300` | `--timeout 300` | Apify run timeout in seconds per IP run. |
| Memory | `--memory 512` | `--memory 512` | Apify run memory in MB, 512 to 1024 (default 512, keeps `apify-actor-start` at one event). |
| Token | `--token ...` | `--token ...` | Apify token. Default: `APIFY_TOKEN` environment variable. |
| JSON file | `--output hosts.json` | `--output hosts.json` | Write full rows to a file. |
| CSV file | `--csv hosts.csv` | `--csv hosts.csv` | Write the flat IP table. |
| Dry run | `--dry-run` | `--dry-run` | Print the exact requests, inputs and charge caps without calling Apify. |
| Help | `--help` | `--help` | Show the options. |

Examples:

```bash
# Preview the requests and spending caps before running
python3 python/shodan_internetdb_cli.py --dry-run

# Inspect a file of hosts and save JSON plus CSV
node node/shodan_internetdb_cli.mjs --ips-file ips.txt --output hosts.json --csv hosts.csv

# Inspect IPv4 and IPv6 addresses with a total cap
python3 python/shodan_internetdb_cli.py --ip 8.8.8.8 --ip 2001:4860:4860::8888 --max-charge 0.01
```

The starter trims whitespace, drops empty entries, deduplicates IPs in input order and validates every value as IPv4 or IPv6 before spending anything. A CIDR block such as `192.0.2.0/24` is rejected with an input error; pass individual addresses.

## Output and derived fields

Every row keeps the Actor fields:

| Field | Meaning |
| --- | --- |
| `ip_address` | IP address returned by Shodan InternetDB. The starter copies the requested IP into error rows. |
| `ports` | Open TCP ports reported for the host, or null when none were reported. |
| `hostnames` | Hostnames associated with the IP, or null. |
| `vulnerabilities` | CVE identifiers from the InternetDB `vulns` list, or null when none were reported. |
| `cpes` | CPE software fingerprints, or null. |
| `tags` | Shodan InternetDB tags such as `cloud`, `self-signed`, `pqc` or `http3`, or null. |
| `source` | Always `Shodan InternetDB`. |
| `scraped_at` | ISO 8601 UTC timestamp from the Actor when the row was saved, or null on an error row. |

The starter preserves every Actor field and adds deterministic fields that make exports easier to filter, validate, join and load:

| Field | Meaning |
| --- | --- |
| `error` | Error text on an error row, otherwise null. |
| `has_error` | True when `error` is a non-empty string. |
| `ip_version` | `ipv4` or `ipv6` from `ip_address`, or null. |
| `port_count` | Number of open ports in `ports`. |
| `has_ports` | True when `port_count` is greater than 0. |
| `risky_ports` | Ports from the risky service list found in `ports`: 21, 23, 445, 1433, 3389, 3306, 5432, 5900, 6379, 9200, 11211 or 27017. |
| `risky_port_count` | Number of ports in `risky_ports`. |
| `has_risky_ports` | True when `risky_port_count` is greater than 0. |
| `web_ports` | Ports from 80, 443, 8080 or 8443 found in `ports`. |
| `web_port_count` | Number of ports in `web_ports`. |
| `has_web_ports` | True when `web_port_count` is greater than 0. |
| `hostname_count` | Number of hostnames in `hostnames`. |
| `cpe_count` | Number of CPE fingerprints in `cpes`. |
| `tag_count` | Number of tags in `tags`. |
| `vulnerability_count` | Number of CVE identifiers in `vulnerabilities`. |
| `has_vulnerabilities` | True when `vulnerability_count` is greater than 0. |
| `is_cloud` | True when `tags` contains `cloud` after lowercasing. |
| `has_self_signed` | True when `tags` contains `self-signed` after lowercasing. |
| `records_returned` | Number of rows returned in the run. |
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

The starter preserves every Actor field and adds derived fields rather than rewriting them. In CSV files, booleans are written as `true` or `false`, nulls as empty cells, primitive lists such as `ports` and `hostnames` joined with `; ` and nested values as compact JSON.

## Behavior, coverage and limits

On each run the Actor reads `ipAddress` and `maxResults`. It calls `https://internetdb.shodan.io/{ipAddress}` with the IP URL-encoded, a `benthepythondev Apify Actor/1.0 (+https://apify.com/benthepythondev)` User-Agent and a 90 second request timeout. It retries up to four times with 2, 4, 6 and 8 second backoff on HTTP 408, 425, 429, 500, 502, 503, 504 and network errors. HTTP 404 with `{"detail":"No information available"}` is not retried; the Actor raises an error and the Apify run finishes FAILED. The `run-sync-get-dataset-items` API answers HTTP 400 with error type `run-failed` for that case, and the starter records an error row for the IP with the run ID from the API message.

The starter sends `memory=512` and `maxResults=1` in every request. The input schema allows `maxResults` from 1 to 1,000, but the upstream endpoint returns one JSON object for one IP and the parser runs in single-row mode, so one run saves at most one record. A batch of N unique IPs is N sequential runs, one per IP, so elapsed time grows by roughly 3 to 4 seconds per IP in observed runs. A failed IP still consumes one `apify-actor-start` event in the observation on `192.0.2.1` (`apify-actor-start: 1`, `apify-default-dataset-item: 0`), which is why the computed cap includes one start event per IP.

The Actor reads Shodan's public InternetDB records. It does not scan ports itself, execute service probes, resolve DNS, fetch web pages, inspect TLS certificates, grade risk or call the paid Shodan API. Shodan InternetDB data can lag live services and can list hostnames that share a reverse DNS record with the IP. Treat `risky_ports`, `web_ports` and `is_cloud` as simple filters over the returned lists, not as a risk verdict. Verify consequential findings against the host or the authoritative source.

## Cost formula

The Actor uses pay-per-event pricing with no monthly fee:

| Event | Free | Bronze | Silver | Gold | Platinum | Diamond |
| --- | --- | --- | --- | --- | --- | --- |
| `apify-actor-start` | $0.00005 | $0.000045 | $0.0000425 | $0.00004 | $0.0000375 | $0.000035 |
| `apify-default-dataset-item` | $0.003 | $0.0027 | $0.00255 | $0.0024 | $0.00225 | $0.0021 |

The Free plan price is $3.00 per 1,000 results. The Store page lists "from $2.40 / 1,000 results", which is the Gold plan rate; Silver is $2.55, Platinum is $2.25 and Diamond is $2.10 per 1,000 results. The start event is charged once per GB of memory with a minimum of one event. The starter requests `memory=512`, so the start event is charged once. The Actor's live default run options list 512 MB of memory and a 300 second timeout.

The starter sends `maxTotalChargeUsd` equal to `ceil(memory / 1024) * $0.00005 + 1 * $0.003` on the Free plan for each IP run. Default input caps one run at `$0.00305`; three IPs cap at `$0.00915`; 1,000 IPs cap at `$3.05`. The cap is a ceiling, not a fixed charge: Apify charges only for the events the Actor actually records. `--max-charge` sets a total ceiling across all runs, split evenly and floored to 5 decimals, so a `$0.02` cap across three IPs sends `$0.00666` per run. Use `--dry-run` to inspect the exact requests and caps before running.

## What the Actor does, and what it does not do

The Actor validates input, requests the public Shodan InternetDB record for one IP, normalizes its JSON into one flat row and saves it to the default dataset. It uses no browser, no Shodan API key and no login.

It does not perform live port scanning, banner grabbing, service fingerprinting, DNS lookups, CVE severity scoring, CPE normalization or historical comparisons. It returns whatever the public InternetDB record lists at run time, which may be incomplete or stale. Shodan InternetDB is a free public service from Shodan; it can change its response shape or rate limits without notice. A host can share a reverse DNS hostname with a large cloud provider while running unrelated services, so read `hostnames` with that in mind.

## Data rights and responsible use

You supply the IP addresses this starter sends to the Apify Actor. The Actor queries `https://internetdb.shodan.io/` for each IP and returns public InternetDB fields. Only submit IP addresses you own or are authorized to assess, and respect Shodan's terms and applicable law. The starter stores nothing itself beyond the files you ask it to write; the run datasets and logs stay in your Apify account under Apify's terms. Keep the run ID, dataset ID, build ID and observation time with reused rows. This starter is an independent MIT-licensed project and is not affiliated with or endorsed by Apify or Shodan.

## Who is this for?

Security operations teams triaging assets and attack surface; vulnerability managers checking which hosts expose remote administration, database or cache ports; developers who want a working Apify run-sync example with a computed charge cap instead of writing an API client by hand; and analysts who need IPv4 and IPv6 InternetDB rows as JSON or CSV without wiring a Shodan API key.

## FAQ

### What does the Shodan InternetDB Scraper Actor return?

One row per IP with `ip_address`, `ports`, `hostnames`, `vulnerabilities` (mapped from InternetDB `vulns`), `cpes`, `tags`, `source` and `scraped_at`. The starter adds `error`, `has_error`, `ip_version`, port and list counts, `risky_ports`, `web_ports`, `is_cloud`, `has_self_signed` and run totals. Only a free Apify API token is needed; InternetDB itself takes no API key.

### Does it support IPv6?

Yes. Shodan InternetDB answers IPv6 lookups and the Actor URL-encodes the address before calling `https://internetdb.shodan.io/{ipAddress}`. The starter validates both IPv4 and IPv6 addresses and reports `ip_version` as `ipv4` or `ipv6`. Live IPv6 checks on December 17, 2026 returned HTTP 200 for `2001:4860:4860::8888` and `2606:4700:4700::1111`.

### How do I inspect multiple IPs in one command?

Pass `--ip` more than once or use `--ips-file ips.txt` with one IP per line. The starter deduplicates the list in input order, caps it at 1,000 IPs and sends one Apify run per IP with its own `maxTotalChargeUsd` cap. Every result row carries the same run totals so CSV and JSON exports are ready to filter.

### Why does an IP come back as an error row?

Shodan InternetDB answers HTTP 404 with `{"detail":"No information available"}` when it has no record for an address, and the Actor fails the run for that IP. The run-sync API returns HTTP 400 with error type `run-failed`, and the starter turns that into a row with `error` set, `has_error: true` and null lists while other IPs keep running.

### What counts as a risky port?

`risky_ports` is the intersection of the host's `ports` with 21 (FTP), 23 (Telnet), 445 (SMB), 1433 (MSSQL), 3389 (RDP), 3306 (MySQL), 5432 (PostgreSQL), 5900 (VNC), 6379 (Redis), 9200 (Elasticsearch), 11211 (Memcached) and 27017 (MongoDB). `web_ports` checks 80, 443, 8080 and 8443. Both are simple filters over the returned list, not a security score.

### How much does a run cost?

On the Apify Free plan, $0.00005 for the Actor Start event per run at 512 MB of memory plus $0.003 per saved result ($3.00 per 1,000 results). One IP cap is `$0.00305`; three IPs cap at `$0.00915`; 1,000 IPs cap at `$3.05`. The Store page shows "from $2.40 / 1,000 results" on the Gold plan. Apify charges only for events actually recorded, and `--dry-run` previews each request and cap before any run.

### Can I export the rows to CSV?

Yes. Add `--csv hosts.csv` to either CLI. The CSV columns are `ip_address, ports, hostnames, vulnerabilities, cpes, tags, source, scraped_at, error, has_error, ip_version, port_count, has_ports, risky_ports, risky_port_count, has_risky_ports, web_ports, web_port_count, has_web_ports, hostname_count, cpe_count, tag_count, vulnerability_count, has_vulnerabilities, is_cloud, has_self_signed, records_returned, unique_ips, resolved_count, error_count, total_ports, unique_port_count, risky_ip_count, total_vulnerabilities, vulnerable_ip_count, cloud_ip_count, max_port_count, ipv4_count, ipv6_count`.

### Does the Actor scan ports live?

No. It reads Shodan's public InternetDB record for the IP. It does not open TCP connections, grab banners, execute service probes or call the paid Shodan API. The data reflects Shodan's latest observation of the address and can lag live services.

### Is this an official product of Apify or Shodan?

No. This is an independent MIT-licensed starter and an independent Apify Actor published by benthepythondev. It is not affiliated with or endorsed by Apify or Shodan.

### Can I schedule it or run it from a workflow?

Yes. Save an Apify Task with your `ipAddress`, schedule it in Apify, or call the documented Apify API endpoint from your own service, cron job, n8n, Make or Zapier. Both scripts have no third-party dependencies and exit non-zero on input, token or API errors. Keep each run's dataset ID and run ID if you need a historical trail.

## Attribution and links

- Apify Actor: [Shodan Internetdb Scraper](https://apify.com/benthepythondev/shodan-internetdb-scraper)
- Actor markdown twin: [shodan-internetdb-scraper.md](https://apify.com/benthepythondev/shodan-internetdb-scraper.md)
- Actor OpenAPI definition: [shodan-internetdb-scraper/api/openapi](https://apify.com/benthepythondev/shodan-internetdb-scraper/api/openapi)
- Apify API token and integrations: [Apify Console - API and Integrations](https://console.apify.com/settings/integrations)
- Apify run-sync-get-dataset-items API: [Apify API v2 docs](https://docs.apify.com/api/v2#/reference/actors/run-collection/run-sync-get-dataset-items)
- Apify pay-per-event pricing: [Apify pay-per-event docs](https://docs.apify.com/actors/monetize/pay-per-event)
- Shodan InternetDB API docs: [internetdb.shodan.io/docs](https://internetdb.shodan.io/docs)
- Other Apify Actors by benthepythondev: [benthepythondev](https://apify.com/benthepythondev)
- Related same-publisher Actors: [CISA KEV Scraper](https://apify.com/benthepythondev/cisa-kev-scraper), [EPSS CVE Scraper](https://apify.com/benthepythondev/epss-cve-scraper), [IPWho.is Lookup Scraper](https://apify.com/benthepythondev/ipwho-is-lookup-scraper), [DNS Records Checker](https://apify.com/benthepythondev/dns-records-checker), [HTTP Headers Checker](https://apify.com/benthepythondev/http-headers-checker), [Feodo Malware IPs Scraper](https://apify.com/benthepythondev/feodo-malware-ips-scraper), [SSLBL SSLs Scraper](https://apify.com/benthepythondev/sslbl-ssls-scraper)

## Development

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```

The tests call no external API. Live checks use `APIFY_TOKEN`, and `--dry-run` never reads it. MIT licensed.
