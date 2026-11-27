# Packet Watch

Packet Watch is a Windows command-line network analyzer that passively captures live traffic with Scapy/Npcap and applies explicit, explainable rules to identify network activity that may indicate an attack. It is written for Python 3.10 and later.

Packet Watch is a rule-based analysis tool, not a guarantee of compromise or a replacement for a full network security monitoring platform. Use it only on networks you own or are authorized to monitor.

## Features

- Live packet capture with Scapy and Npcap; packets are processed in memory rather than saved as a PCAP.
- Ten configurable detection rules, using a rolling window of packet observations.
- Severity scores, evidence, observed values, configured thresholds, and MITRE ATT&CK references on alerts.
- Optional AbuseIPDB reputation lookups and SSLBL JA3 fingerprint lookups.
- IP/port allowlisting, chronological alert timelines, Rich terminal output, and CSV/PDF reports.
- Windows adapter discovery and mapping to the corresponding Npcap interface.

### Detection rules

| Rule | Detection |
| --- | --- |
| `PW-PORT-001` | Port scanning: many request-side destination ports from one source |
| `PW-SYN-001` | SYN flood indicators: elevated SYN activity and SYN/SYN-ACK relationship |
| `PW-ARP-001` | ARP spoofing indicator: conflicting IP-to-MAC observations |
| `PW-DNS-001` | DNS tunneling indicators: query volume, label length, and entropy heuristics |
| `PW-BRUTE-001` | Repeated TCP connection attempts to selected service ports |
| `PW-JA3-001` | TLS ClientHello JA3 fingerprint matches SSLBL threat data |
| `PW-ICMP-001` | Elevated ICMP packet count |
| `PW-PING-001` | ICMP activity to many distinct destination IPs |
| `PW-MAC-001` | Many distinct observed source MAC addresses |
| `PW-MISMATCH-001` | Repeated use of protocol/destination-port combinations outside configured signatures |

These are indicators based on observable network behavior, not proof of malicious intent. Thresholds and service signatures may need tuning for the monitored network.

## Requirements

- Windows 10 or 11
- Python 3.10+
- Npcap installed and available to Scapy
- An elevated terminal may be required, depending on capture-driver and interface permissions

Wireshark is not required for the normal Packet Watch workflow.

## Installation

From the project directory, create a virtual environment and install the dependencies:

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Install Npcap from the [official Npcap project](https://npcap.com/). If you want to use the optional AbuseIPDB integration, copy the example environment file:

```powershell
Copy-Item .env.example .env
```

See [Windows setup](docs/windows-setup.md) for additional setup and interface guidance.

## Configuration

Edit [`config/config.json`](config/config.json) to set:

- The rolling detection window and periodic report interval.
- Capture interface and promiscuous-mode setting.
- Whitelisted IP addresses and destination ports.
- Detector thresholds.
- AbuseIPDB and SSLBL settings, including request timeouts and refresh intervals.

To enable AbuseIPDB lookups, set `PACKET_WATCH_ABUSEIPDB_API_KEY` in `.env`. Keep `.env` private; it is ignored by Git. Without a configured key, AbuseIPDB enrichment is unavailable.

SSLBL JA3 feed lookups are enabled in the default configuration and refresh at most once every 15 minutes by default. Feed access is best-effort: if the feed is unavailable, packet processing continues, but JA3-match detections depend on available feed data.

The application may contact AbuseIPDB and SSLBL for these optional lookups. Packet capture itself is passive; these enrichment requests are outbound network traffic.

## Usage

Run commands from the project directory:

```powershell
# List Scapy/Npcap capture interfaces
.\.venv\Scripts\python.exe -m packet_watch interfaces

# Show the active Windows adapter and its Npcap interface
.\.venv\Scripts\python.exe -m packet_watch interfaces --active

# Show configuration/session information
.\.venv\Scripts\python.exe -m packet_watch info

# Start capture on a named interface
.\.venv\Scripts\python.exe -m packet_watch monitor --interface "YOUR INTERFACE NAME"

# Or let Packet Watch select the active Windows interface
.\.venv\Scripts\python.exe -m packet_watch monitor --auto
```

Press `Ctrl+C` to stop monitoring. Packet Watch writes final CSV and PDF reports to `reports/`; periodic reports are also written at the configured interval. The rolling detection state continues across periodic report exports and is held in memory for the running process.

The `export` command exports the current in-memory session and is intended for embedded/library use; a separate command invocation does not restore a previous monitoring session.

Use `--help` for CLI options. To select a non-default configuration file, put the global option before the subcommand, for example:

```powershell
.\.venv\Scripts\python.exe -m packet_watch --config "config\lab.json" info
```

## Reports and alert handling

CSV reports include alert details, evidence, observed values, thresholds, MITRE metadata, available reputation/JA3 enrichment, whitelist status, and timeline correlation fields. PDF reports provide an incident-oriented summary rather than a packet dump.

Whitelisted detections are suppressed from normal alert output but retained in reports and the timeline with their suppression reason. Reports contain alert and network metadata; protect them according to your organization's data-handling practices.

## Testing

Run the unit and integration tests from the project directory:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The tests exercise rolling state, detection, enrichment behavior, and reporting with test data. They do not validate live capture through Npcap.

## Architecture

```text
Scapy/Npcap capture
        -> packet parser
        -> per-source rolling state
        -> detection rules and severity scoring
        -> whitelist handling
        -> optional threat-intelligence enrichment
        -> alert timeline and Rich terminal output
        -> CSV/PDF reports
```

The implementation and further details are documented in [architecture](docs/architecture.md), [detection rules](docs/detection-rules.md), [limitations](docs/limitations.md), and [Windows setup](docs/windows-setup.md).

## Limitations

- Packet Watch provides network-only visibility. It does not inspect processes, files, memory, or endpoint behavior.
- Encrypted application payloads are not decrypted or inspected.
- On a switched network, a host normally sees traffic delivered to its interface; broader visibility requires suitable network placement, such as a mirror port or gateway.
- Monitoring must be running while the activity occurs. Packet Watch does not provide persistent, centralized collection.
- JA3 is a supporting indicator; unrelated applications can share TLS fingerprints.
- Threshold rules can produce false positives and require environment-specific tuning.

Machine-learning detection, statistical baselining, distributed collection, centralized analysis, endpoint telemetry, and SIEM/XDR functionality are not implemented.
