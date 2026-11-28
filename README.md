# Packet Watch

Packet Watch is a Windows command-line network intrusion analyzer. It passively captures packets with Scapy and Npcap, keeps bounded rolling observations in memory, and applies ten explicit detection rules to produce explainable alerts.

The project is designed for authorized local monitoring and academic/lab use. It is rule-based: an alert is an indicator that a configured signature or threshold was observed, not proof of compromise or malicious intent.

## Highlights

- Live Windows packet capture through Scapy and Npcap
- Optional active-adapter discovery and mapping to the matching Npcap interface
- Ten rolling-window detectors with Low, Medium, High, and Critical severity
- Evidence, observed values, configured thresholds, and MITRE ATT&CK metadata
- IP and destination-port allowlisting with audit-preserving suppression
- Optional AbuseIPDB reputation checks for public source IPs
- Optional SSLBL JA3 fingerprint enrichment for TLS ClientHellos
- Chronological alert correlation by source IP
- Rich terminal output plus CSV and incident-style PDF reports
- Unit and integration tests for state, detections, enrichment, and reporting

Packet Watch is a network-only CLI. It does not inspect endpoint processes, files, memory, application payloads, or encrypted application content.

## Detection coverage

| Rule | Detects |
| --- | --- |
| `PW-PORT-001` | Many request-side destination ports observed from one source |
| `PW-SYN-001` | Elevated SYN activity and an unusual SYN/SYN-ACK relationship |
| `PW-ARP-001` | Conflicting IPv4-to-MAC mappings in the rolling window |
| `PW-DNS-001` | DNS query volume combined with label-length and Shannon-entropy heuristics |
| `PW-BRUTE-001` | Repeated TCP connection attempts to authentication or administrative service ports |
| `PW-JA3-001` | A calculated TLS JA3 MD5 fingerprint matched by the SSLBL feed |
| `PW-ICMP-001` | Elevated ICMP packet volume |
| `PW-PING-001` | ICMP traffic from one source to many distinct destination IPs |
| `PW-MAC-001` | Many distinct source MAC addresses associated with a source |
| `PW-MISMATCH-001` | Repeated TCP/UDP traffic on destination ports outside the known service-port signatures |

Exact thresholds are in [`config/config.json`](config/config.json). They are tunable examples, not universal security baselines. The detectors also use deduplicated alert keys and suppress the same condition for 60 seconds.

## Requirements

- Windows 10 or Windows 11
- Python 3.10 or later
- Npcap installed and visible to Scapy
- Administrator privileges when the selected capture interface requires them

Npcap is required for live capture. Wireshark is not required.

## Installation

Open PowerShell in the project directory:

```powershell
py -3.10 -m venv .venv
.\\.venv\Scripts\python.exe -m pip install --upgrade pip
.\\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If Python 3.10 is not your selected launcher, use `py -3.11`, `py -3.12`, or `py -3.13` as appropriate.

Install Npcap from the [official Npcap project](https://npcap.com/) before starting a live capture.

To expose the `packet-watch` console command in the virtual environment, install the project in editable mode:

```powershell
.\\.venv\Scripts\python.exe -m pip install -e .
```

The commands below use `python -m packet_watch`, which works without the editable console script.

## Configuration

[`config/config.json`](config/config.json) controls:

- The rolling observation window, default 60 seconds
- Periodic report interval, default 300 seconds
- Capture interface and promiscuous mode
- IP and destination-port whitelist entries
- Thresholds for all ten detectors
- AbuseIPDB lookup timeout, cache, and maximum report age
- SSLBL feed URL, refresh interval, timeout, and enablement

For AbuseIPDB, copy the example environment file and add an API key:

```powershell
Copy-Item .env.example .env
```

Set:

```dotenv
PACKET_WATCH_ABUSEIPDB_API_KEY=your_api_key
PACKET_WATCH_LOG_LEVEL=INFO
```

Keep `.env` private and never commit API keys. Public source IPs may be queried at alert time; private, loopback, link-local, and reserved addresses are skipped. AbuseIPDB results are cached for 15 minutes by default. If no key is configured or lookups fail, monitoring continues without reputation data.

SSLBL enrichment is enabled in the default configuration and refreshes at most once every 15 minutes. The feed is best-effort: an unavailable or not-yet-loaded feed does not stop capture, and JA3 results are marked accordingly.

Configuration precedence is JSON for detector and reporting behavior, plus environment variables for the AbuseIPDB key and log level.

## Command-line usage

Run commands from the project directory.

```powershell
# List Scapy/Npcap capture interfaces
.\\.venv\Scripts\python.exe -m packet_watch interfaces

# Show the active Windows adapter and its exact Npcap interface
.\\.venv\Scripts\python.exe -m packet_watch interfaces --active

# Show configuration summary
.\\.venv\Scripts\python.exe -m packet_watch info

# Start capture on a named Scapy/Npcap interface
.\\.venv\Scripts\python.exe -m packet_watch monitor --interface "YOUR INTERFACE NAME"

# Discover and use the active Windows adapter
.\\.venv\Scripts\python.exe -m packet_watch monitor --auto

# Export the current in-process session
.\\.venv\Scripts\python.exe -m packet_watch export --prefix manual
```

After editable installation, the equivalent executable form is available:

```powershell
.\\.venv\Scripts\packet-watch.exe monitor --auto
```

Press `Ctrl+C` during monitoring to stop capture. Packet Watch then writes a final CSV and PDF report to `reports/`. It also writes periodic reports at the configured reporting interval.

The `export` command exports only the app instance's current in-memory alerts. It does not load or restore a previous monitoring session.

Use `--help` for command options. For a non-default JSON configuration, place `--config` before the subcommand:

```powershell
.\\.venv\Scripts\python.exe -m packet_watch --config "config\lab.json" info
```

Additional Windows setup guidance is available in [docs/windows-setup.md](docs/windows-setup.md).

## Reports and alert handling

CSV reports contain:

- Alert identity, timestamp, flow, rule, severity, and attack type
- Evidence, observed values, and configured thresholds
- MITRE technique, name, and tactic
- AbuseIPDB and JA3 enrichment values when available
- Whitelist suppression status and reason
- Chronological source-based correlation fields

PDF reports provide a session summary, individual incident entries, enrichment details, and an alert timeline. Reports are written with two separate names sharing the same timestamp prefix: `prefix_YYYYMMDD_HHMMSS.csv` and `prefix_YYYYMMDD_HHMMSS.pdf`.

Whitelisted detections are not printed as normal terminal alerts. They are retained in the in-memory suppressed-alert audit list, correlation timeline, final reports, and periodic reports.

Reports may contain IP addresses, port numbers, timestamps, and network metadata. Protect them according to local data-handling requirements.

## Architecture

```text
Scapy/Npcap live capture
  -> PacketParser
  -> timestamp-bounded per-source RollingStateTracker
  -> ten DetectionEngine detectors
  -> deterministic severity and MITRE mapping
  -> whitelist filtering
  -> optional AbuseIPDB and SSLBL enrichment
  -> source-correlation timeline
  -> Rich terminal and CSV/PDF output
```

Packets are processed live with Scapy's `store=False` behavior. The rolling state is retained across periodic report exports and only expires observations when their timestamp leaves the configured window.

See [docs/architecture.md](docs/architecture.md) for the implementation pipeline and [docs/detection-rules.md](docs/detection-rules.md) for rule behavior.

## Testing

Run the unit and integration suite from the project directory:

```powershell
.\\.venv\Scripts\python.exe -m pytest -q
```

The suite exercises rolling state, all detectors, severity, enrichment boundaries, alert correlation, whitelisting, and CSV/PDF generation. It does not exercise Windows live capture through Npcap.

## Limitations

- Visibility is limited to traffic that reaches the capture interface.
- On a switched network, a host normally sees its own and directed/broadcast traffic rather than all local traffic. Mirror-port or gateway placement may provide wider visibility.
- The analyzer has no persistent packet database or centralized multi-host collection.
- It must be running during the observed activity; it cannot reconstruct missed sessions.
- TLS payloads are not decrypted, and JA3 is only a supporting indicator.
- Threshold detectors can produce false positives and require network-specific tuning.
- The project is a CLI/lab analyzer, not an enterprise SIEM, EDR, or NDR platform.

Machine learning, statistical baselines, distributed collectors, endpoint telemetry, centralized analysis, and SIEM/XDR functionality are not implemented.

## License

Packet Watch is available under the MIT License. See [LICENSE](LICENSE).
