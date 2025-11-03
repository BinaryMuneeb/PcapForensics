# PcapForenser

Professional network forensics investigation tool for analyzing PCAP packet captures and uncovering security incidents.

## What It Does

PcapForenser analyzes network traffic to detect attacks, extract evidence, find stolen data, identify malware communication, and generate comprehensive forensics reports for incident investigation and legal proceedings.

## Quick Start

```bash
chmod +x PcapForenser.sh
./PcapForenser.sh evidence.pcap
```

## Features

- Chain of Custody (MD5/SHA256 verification)
- Flow Analysis (communication mapping)
- Application Layer (HTTP, DNS, TLS)
- Anomaly Detection (attacks, scans, floods)
- Timeline Reconstruction (incident timeline)
- Credential Detection (exposed passwords)
- Data Exfiltration (stolen data tracking)
- Internal vs External (threat classification)
- Persistence Detection (backdoors, C2)
- Incident Classification (severity scoring)

## Installation

```bash
git clone https://github.com/BinaryMuneeb/PcapForenser.git
cd PcapForenser
chmod +x PcapForenser.sh
```

## Usage

Interactive Mode:
```bash
./PcapForenser.sh evidence.pcap
```

Auto Full Report:
```bash
./PcapForenser.sh evidence.pcap --auto
```

## Example Commands

```bash
# Analyze network traffic
./PcapForenser.sh network_capture.pcap --auto

# View findings summary
cat FORENSICS_REPORTS/*/00_FORENSICS_SUMMARY.txt

# Check for data theft
cat FORENSICS_REPORTS/*/07_EXFILTRATION.txt

# Find attack source
cat FORENSICS_REPORTS/*/02_FLOW_ANALYSIS.txt

# Detect malware beaconing
cat FORENSICS_REPORTS/*/09_PERSISTENCE.txt

# Check incident severity
cat FORENSICS_REPORTS/*/10_INCIDENT_CLASSIFICATION.txt
```

## Common Scenarios

Data Breach: Check 07_EXFILTRATION.txt
Malware Detection: Check 04_ANOMALIES.txt and 09_PERSISTENCE.txt
Insider Threat: Check 08_INTERNAL_EXTERNAL.txt and 07_EXFILTRATION.txt
Port Scanning: Check 04_ANOMALIES.txt and 02_FLOW_ANALYSIS.txt
Ransomware: Check 10_INCIDENT_CLASSIFICATION.txt and 09_PERSISTENCE.txt

## Output Reports

11 comprehensive analysis files generated:
- Executive summary
- Chain of custody
- Network flows
- Application data
- Attack signatures
- Event timeline
- Exposed credentials
- Data exfiltration
- Internal/external traffic
- Persistence mechanisms
- Incident classification

All reports saved to: FORENSICS_REPORTS/CASE_ID_TIMESTAMP/

## Requirements

- Linux/Mac
- Bash
- tcpdump
- Standard Unix tools (awk, grep, sed, sort, uniq)

Install tcpdump: sudo apt-get install tcpdump

## Menu Options

Run the tool and select from menu:

1. Chain of Custody
2. Flow Analysis
3. Application Layer
4. Anomalies
5. Timeline
6. Credentials
7. Exfiltration
8. Internal/External
9. Persistence
10. Classification
11. Full Report
12. Help Menu
13. Exit

## Use Cases

Incident Response, Threat Investigation, Compliance Reporting, Security Training, Malware Analysis, Legal Investigation

## License

MIT License

## Coded By

Muneeb, Salman & Usman

---

PcapForenser - Professional Forensics Investigation Tool
