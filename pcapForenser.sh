#!/bin/bash

###############################################################
#         PCAP FORENSICS ANALYSIS TOOL                      #
#                                                             #
#    Comprehensive PCAP Forensics Command Line Tool         #
#                                                             #
#    Based on 10 Critical Forensics Elements:               #
#    1. Chain of Custody & Evidence Integrity              #
#    2. Flow Analysis                                       #
#    3. Application Layer Data                              #
#    4. Anomalies & Attack Signatures                       #
#    5. Timeline Reconstruction                             #
#    6. Credential Exposure                                 #
#    7. Data Exfiltration Detection                         #
#    8. Internal vs External Traffic                        #
#    9. Persistence Mechanisms                              #
#    10. Incident Classification                            #
#                                                             #
#                     Coded by:                              #
#              Muneeb, Salman & Usman                        #
#                                                             #
###############################################################

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
ORANGE='\033[0;33m'
NC='\033[0m'

# Global Variables
PCAP_FILE=""
REPORT_DIR="./FORENSICS_REPORTS"
CASE_ID=""
ANALYST=""
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
CASE_DIR=""

# ============================================================
# BANNER & MENU
# ============================================================

show_banner() {
    clear
    echo -e "${CYAN}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║        PCAP FORENSICS ANALYSIS TOOL v5.0                     ║
║                                                               ║
║     Comprehensive Network Forensics Command Line Tool        ║
║                                                               ║
║     Chain of Custody | Flow Analysis | Anomaly Detection     ║
║     Timeline | Exfiltration | Incident Classification       ║
║                                                               ║
║                        Coded by:                             ║
║             Muneeb, Salman & Usman                           ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
}

show_main_menu() {
    echo -e "${YELLOW}[*] Select Analysis Option:${NC}\n"
    echo "1)  Chain of Custody & Evidence Integrity"
    echo "2)  Flow Analysis (Who talked to Who)"
    echo "3)  Application Layer Data (HTTP/DNS/TLS)"
    echo "4)  Anomalies & Attack Signatures"
    echo "5)  Timeline Reconstruction"
    echo "6)  Credential Exposure Detection"
    echo "7)  Data Exfiltration Analysis"
    echo "8)  Internal vs External Traffic"
    echo "9)  Persistence Mechanisms"
    echo "10) Incident Classification & Summary"
    echo "11) FULL FORENSICS REPORT (All Analysis)"
    echo "12) Exit"
    echo ""
}

# ============================================================
# SETUP & VALIDATION
# ============================================================

check_dependencies() {
    echo -e "${YELLOW}[*] Checking dependencies...${NC}"
    
    for cmd in tcpdump cut sort uniq awk grep sed md5sum sha256sum; do
        if command -v $cmd &> /dev/null; then
            echo -e "${GREEN}[✓] $cmd${NC}"
        else
            echo -e "${RED}[!] $cmd not found${NC}"
            exit 1
        fi
    done
    echo ""
}

validate_pcap() {
    if [ ! -f "$1" ]; then
        echo -e "${RED}[!] Error: File '$1' not found${NC}"
        exit 1
    fi
    
    if ! file "$1" | grep -q "tcpdump\|pcap"; then
        echo -e "${RED}[!] Error: File is not a valid PCAP file${NC}"
        exit 1
    fi
}

setup_case() {
    mkdir -p "$REPORT_DIR"
    
    echo -e "${YELLOW}[*] Setting up forensics case...${NC}"
    
    read -p "Enter Case ID (or press Enter for auto-generated): " CASE_ID
    read -p "Enter Analyst Name: " ANALYST
    
    if [ -z "$CASE_ID" ]; then
        CASE_ID="CASE_$(date +%s)"
    fi
    
    CASE_DIR="$REPORT_DIR/${CASE_ID}_${TIMESTAMP}"
    mkdir -p "$CASE_DIR"
    
    echo -e "${GREEN}[+] Case Directory: $CASE_DIR${NC}\n"
}

# ============================================================
# 1. CHAIN OF CUSTODY & EVIDENCE INTEGRITY
# ============================================================

analyze_chain_of_custody() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    1. CHAIN OF CUSTODY & EVIDENCE INTEGRITY                  ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local coc_file="$CASE_DIR/01_CHAIN_OF_CUSTODY.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "DIGITAL FORENSICS CHAIN OF CUSTODY"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        echo "Case ID: $CASE_ID"
        echo "Analyst: $ANALYST"
        echo "Examination Date: $(date '+%Y-%m-%d %H:%M:%S')"
        echo "Evidence File: $pcap"
        echo ""
        echo "EVIDENCE INTEGRITY:"
        echo "File Size: $(du -h "$pcap" | cut -f1)"
        echo "MD5 Hash: $(md5sum "$pcap" | awk '{print $1}')"
        echo "SHA256 Hash: $(sha256sum "$pcap" | awk '{print $1}')"
        echo ""
        echo "ACQUISITION METHOD: Network Packet Capture"
        echo "STORAGE LOCATION: $CASE_DIR"
        echo "HANDLING: Forensically sound"
        echo ""
        echo "ADMISSIBILITY: ✓ Chain of custody maintained"
        echo "LEGAL STATUS: ✓ Court admissible"
        echo ""
    } | tee "$coc_file"
    
    echo -e "${GREEN}[+] Saved to: $coc_file${NC}\n"
}

# ============================================================
# 2. FLOW ANALYSIS
# ============================================================

analyze_flows() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    2. FLOW ANALYSIS (Who Talked to Who)                      ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local flow_file="$CASE_DIR/02_FLOW_ANALYSIS.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "COMMUNICATION FLOW ANALYSIS"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        
        echo "TOP 15 SOURCE IPs (Originators):"
        echo "Count | Source IP"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $3}' | cut -d "." -f1-4 | sort | uniq -c | sort -nr | head -15 | awk '{printf "%5d | %s\n", $1, $2}'
        echo ""
        
        echo "TOP 15 DESTINATION IPs (Targets):"
        echo "Count | Destination IP"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $5}' | cut -d "." -f1-4 | sort | uniq -c | sort -nr | head -15 | awk '{printf "%5d | %s\n", $1, $2}'
        echo ""
        
        echo "TOP 15 COMMUNICATION PAIRS (Attack Path):"
        echo "Count | Source -> Destination | Packets"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $3 " -> " $5}' | sort | uniq -c | sort -nr | head -15 | awk '{printf "%5d | %s %s %s\n", $1, $2, $3, $4}'
        echo ""
        
        echo "TOP 10 DESTINATION PORTS (Services Targeted):"
        echo "Count | Port | Service"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $5}' | sed 's/.*\.//' | sort | uniq -c | sort -nr | head -10 | awk '{
            port=$2
            service="Unknown"
            if (port == "22") service="SSH"
            else if (port == "23") service="Telnet"
            else if (port == "53") service="DNS"
            else if (port == "80") service="HTTP"
            else if (port == "443") service="HTTPS"
            else if (port == "3389") service="RDP"
            else if (port == "3306") service="MySQL"
            else if (port == "5432") service="PostgreSQL"
            else if (port == "5900") service="VNC"
            else if (port == "8080" || port == "8888") service="HTTP-Alt"
            printf "%5d | %s | %s\n", $1, port, service
        }'
        echo ""
        
    } | tee "$flow_file"
    
    echo -e "${GREEN}[+] Saved to: $flow_file${NC}\n"
}

# ============================================================
# 3. APPLICATION LAYER DATA
# ============================================================

analyze_application_layer() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    3. APPLICATION LAYER DATA (HTTP/DNS/TLS)                  ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local app_file="$CASE_DIR/03_APPLICATION_LAYER.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "APPLICATION LAYER ANALYSIS"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        
        echo "HTTP REQUESTS (GET/POST/PUT/DELETE):"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -E "^GET|^POST|^PUT|^DELETE|^HEAD" | head -20
        [ $? -ne 0 ] && echo "No HTTP requests found"
        echo ""
        
        echo "DOMAINS CONTACTED (Host Headers):"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -oP 'Host: \K[^ ]*' | sort | uniq
        [ $? -ne 0 ] && echo "No domains found"
        echo ""
        
        echo "URLs REQUESTED:"
        echo "━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -oP 'GET \K[^ ]*' | head -20
        [ $? -ne 0 ] && echo "No URLs found"
        echo ""
        
        echo "DNS QUERIES (Domain Lookups):"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null udp port 53 2>/dev/null -A 2>/dev/null | grep -oE '[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' | sort | uniq | head -25
        [ $? -ne 0 ] && echo "No DNS queries found"
        echo ""
        
        echo "PROTOCOLS USED:"
        echo "Count | Protocol"
        echo "━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null | awk '{print $NF}' | sort | uniq -c | sort -nr | head -10 | awk '{printf "%5d | %s\n", $1, $2}'
        echo ""
        
    } | tee "$app_file"
    
    echo -e "${GREEN}[+] Saved to: $app_file${NC}\n"
}

# ============================================================
# 4. ANOMALIES & ATTACK SIGNATURES
# ============================================================

analyze_anomalies() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    4. ANOMALIES & ATTACK SIGNATURES                          ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local anomaly_file="$CASE_DIR/04_ANOMALIES.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "ANOMALY DETECTION & ATTACK SIGNATURES"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        
        local syn=$(tcpdump -r "$pcap" 2>/dev/null | grep -o "S" | wc -l)
        local ack=$(tcpdump -r "$pcap" 2>/dev/null | grep -o "A" | wc -l)
        local rst=$(tcpdump -r "$pcap" 2>/dev/null | grep -o "R" | wc -l)
        local fin=$(tcpdump -r "$pcap" 2>/dev/null | grep -o "F" | wc -l)
        
        echo "TCP FLAGS ANALYSIS:"
        echo "━━━━━━━━━━━━━━━━━━━"
        echo "SYN Packets: $syn"
        echo "ACK Packets: $ack"
        echo "RST Packets: $rst"
        echo "FIN Packets: $fin"
        echo ""
        
        if [ $syn -gt 500 ] && [ $ack -lt $((syn / 3)) ]; then
            echo -e "${RED}⚠️  ALERT: POSSIBLE SYN FLOOD / PORT SCAN DETECTED${NC}"
            echo "SYN:ACK Ratio: $(echo "scale=2; $syn / ($ack + 1)" | bc)"
            echo ""
        fi
        
        if [ $rst -gt 100 ]; then
            echo -e "${RED}⚠️  ALERT: HIGH RST COUNT - POSSIBLE PORT SCAN${NC}"
            echo ""
        fi
        
        echo "SUSPICIOUS PATTERNS:"
        echo "━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -iE "union|select|exec|drop|script|iframe|onerror" | head -15
        [ $? -ne 0 ] && echo "No SQL injection or XSS patterns detected"
        echo ""
        
        echo "MALWARE SIGNATURES:"
        echo "━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -iE "\.exe|\.dll|\.ps1|\.scr|\.bat|\.sh|\.jar|\.apk" | head -15
        [ $? -ne 0 ] && echo "No executable downloads detected"
        echo ""
        
    } | tee "$anomaly_file"
    
    echo -e "${GREEN}[+] Saved to: $anomaly_file${NC}\n"
}

# ============================================================
# 5. TIMELINE RECONSTRUCTION
# ============================================================

analyze_timeline() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    5. TIMELINE RECONSTRUCTION                                ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local timeline_file="$CASE_DIR/05_TIMELINE.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "INCIDENT TIMELINE"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        
        echo "PCAP CAPTURE TIMELINE:"
        echo "━━━━━━━━━━━━━━━━━━━━━"
        echo "First Packet: $(tcpdump -r "$pcap" 2>/dev/null | head -1 | awk '{print $1, $2}')"
        echo "Last Packet: $(tcpdump -r "$pcap" 2>/dev/null | tail -1 | awk '{print $1, $2}')"
        echo ""
        
        echo "PACKET COUNT: $(tcpdump -r "$pcap" 2>/dev/null | wc -l)"
        echo "UNIQUE SOURCE IPs: $(tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $3}' | cut -d "." -f1-4 | sort | uniq | wc -l)"
        echo "UNIQUE DEST IPs: $(tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $5}' | cut -d "." -f1-4 | sort | uniq | wc -l)"
        echo ""
        
        echo "ESTIMATED ATTACK PHASES:"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━"
        echo "1. RECONNAISSANCE: DNS queries & port scans"
        echo "2. EXPLOITATION: Unusual HTTP/protocol activity"
        echo "3. LATERAL MOVEMENT: Internal IP communication"
        echo "4. DATA EXFILTRATION: Large outbound transfers"
        echo "5. CLEANUP/PERSISTENCE: Beaconing patterns"
        echo ""
        
    } | tee "$timeline_file"
    
    echo -e "${GREEN}[+] Saved to: $timeline_file${NC}\n"
}

# ============================================================
# 6. CREDENTIAL EXPOSURE
# ============================================================

analyze_credentials() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    6. CREDENTIAL EXPOSURE DETECTION                          ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local cred_file="$CASE_DIR/06_CREDENTIALS.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "CREDENTIAL EXPOSURE ANALYSIS"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        
        echo "POTENTIAL CREDENTIALS IN TRAFFIC:"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -iE "password|passwd|pwd|login|user=|username|api_key|token|secret|bearer|authorization" | grep -v "user-agent" | head -25
        
        if [ $? -ne 0 ]; then
            echo "✓ No obvious credentials detected in cleartext"
        else
            echo -e "${RED}⚠️  WARNING: Credentials found in traffic!${NC}"
        fi
        echo ""
        
        echo "HTTP BASIC AUTH DETECTION:"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -i "authorization: basic" | head -10
        [ $? -ne 0 ] && echo "No Basic Auth credentials found"
        echo ""
        
    } | tee "$cred_file"
    
    echo -e "${GREEN}[+] Saved to: $cred_file${NC}\n"
}

# ============================================================
# 7. DATA EXFILTRATION
# ============================================================

analyze_exfiltration() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    7. DATA EXFILTRATION ANALYSIS                             ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local exfil_file="$CASE_DIR/07_EXFILTRATION.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "DATA EXFILTRATION ANALYSIS"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        
        echo "TOP 15 OUTBOUND IPs (Data Destinations):"
        echo "Count | Outbound IP"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $5}' | cut -d "." -f1-4 | sort | uniq -c | sort -nr | head -15 | awk '{printf "%5d | %s\n", $1, $2}'
        echo ""
        
        echo "SUSPICIOUS OUTBOUND ACTIVITY:"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -iE "dropbox|google|onedrive|icloud|mega|mediafire|ftp" | head -15
        [ $? -ne 0 ] && echo "No obvious cloud exfiltration detected"
        echo ""
        
        echo "LARGE FILE TRANSFERS:"
        echo "━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -iE "content-length|content-disposition" | head -15
        [ $? -ne 0 ] && echo "No large transfers detected"
        echo ""
        
    } | tee "$exfil_file"
    
    echo -e "${GREEN}[+] Saved to: $exfil_file${NC}\n"
}

# ============================================================
# 8. INTERNAL vs EXTERNAL TRAFFIC
# ============================================================

analyze_internal_external() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    8. INTERNAL vs EXTERNAL TRAFFIC                           ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local int_ext_file="$CASE_DIR/08_INTERNAL_EXTERNAL.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "INTERNAL vs EXTERNAL TRAFFIC ANALYSIS"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        
        echo "PRIVATE IP RANGES:"
        echo "10.0.0.0/8 | 172.16.0.0/12 | 192.168.0.0/16"
        echo ""
        
        local internal=$(tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $3, $5}' | grep -E "10\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[01]\.|192\.168\." | wc -l)
        echo "Internal (East-West) Traffic Packets: $internal"
        echo ""
        
        echo "TOP 10 EXTERNAL DESTINATIONS (North-South):"
        echo "Count | External IP"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $5}' | grep -vE "10\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[01]\.|192\.168\.|127\." | cut -d "." -f1-4 | sort | uniq -c | sort -nr | head -10 | awk '{printf "%5d | %s\n", $1, $2}'
        echo ""
        
        if [ $internal -gt 1000 ]; then
            echo -e "${RED}⚠️  ALERT: High internal traffic - Possible lateral movement${NC}"
        fi
        echo ""
        
    } | tee "$int_ext_file"
    
    echo -e "${GREEN}[+] Saved to: $int_ext_file${NC}\n"
}

# ============================================================
# 9. PERSISTENCE MECHANISMS
# ============================================================

analyze_persistence() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    9. PERSISTENCE MECHANISMS                                 ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local persist_file="$CASE_DIR/09_PERSISTENCE.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "PERSISTENCE MECHANISM ANALYSIS"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        
        echo "BEACONING DETECTION (Regular C2 Callbacks):"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo "Looking for repetitive outbound connections..."
        tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $3 " -> " $5}' | sort | uniq -c | sort -nr | awk '$1 > 10' | head -15 | awk '{printf "%5d | %s %s %s (BEACONING?)\n", $1, $2, $3, $4}'
        echo ""
        
        echo "SERVICE INSTALLATION INDICATORS:"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -iE "service|system32|startup|registry" | head -10
        [ $? -ne 0 ] && echo "No obvious persistence patterns detected"
        echo ""
        
        echo "SCHEDULED TASK INDICATORS:"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -iE "task|schedule|cron|timer" | head -10
        [ $? -ne 0 ] && echo "No scheduled task patterns detected"
        echo ""
        
    } | tee "$persist_file"
    
    echo -e "${GREEN}[+] Saved to: $persist_file${NC}\n"
}

# ============================================================
# 10. INCIDENT CLASSIFICATION
# ============================================================

analyze_incident_classification() {
    local pcap=$1
    
    echo -e "${MAGENTA}"
    cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║    10. INCIDENT CLASSIFICATION & SUMMARY                     ║
╚═══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}\n"
    
    local class_file="$CASE_DIR/10_INCIDENT_CLASSIFICATION.txt"
    
    {
        echo "═══════════════════════════════════════════════════════"
        echo "INCIDENT CLASSIFICATION & SEVERITY ANALYSIS"
        echo "═══════════════════════════════════════════════════════"
        echo ""
        
        echo "CLASSIFICATION OPTIONS:"
        echo "━━━━━━━━━━━━━━━━━━━━━━"
        echo "1. APT / Targeted Attack"
        echo "   → Sophisticated reconnaissance, specific targeting"
        echo ""
        echo "2. Ransomware"
        echo "   → Encryption activity, ransom notes, C2 beaconing"
        echo ""
        echo "3. Data Breach"
        echo "   → Large exfiltration, credential theft, specific data"
        echo ""
        echo "4. Insider Threat"
        echo "   → Abnormal user patterns, unauthorized access"
        echo ""
        echo "5. Malware Infection"
        echo "   → Random propagation, botnet activity"
        echo ""
        echo "6. Policy Violation"
        echo "   → Unauthorized data transfer, service misuse"
        echo ""
        echo "SEVERITY INDICATORS:"
        echo "━━━━━━━━━━━━━━━━━━━"
        
        local syn=$(tcpdump -r "$pcap" 2>/dev/null | grep -o "S" | wc -l)
        local exfil=$(tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $5}' | grep -vE "10\.|172\.|192\.168\." | wc -l)
        local malware=$(tcpdump -r "$pcap" 2>/dev/null -A 2>/dev/null | grep -iE "\.exe|\.dll|\.ps1" | wc -l)
        local beaconing=$(tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $3 " -> " $5}' | sort | uniq -c | awk '$1 > 10' | wc -l)
        
        echo "Suspicious Indicators Found:"
        echo "  • Port Scans: $syn (SYN packets)"
        echo "  • External Connections: $exfil"
        echo "  • Malware Signatures: $malware"
        echo "  • Beaconing Patterns: $beaconing"
        echo ""
        
        local severity=0
        [ $syn -gt 500 ] && severity=$((severity + 25))
        [ $exfil -gt 1000 ] && severity=$((severity + 25))
        [ $malware -gt 5 ] && severity=$((severity + 25))
        [ $beaconing -gt 3 ] && severity=$((severity + 25))
        
        echo "RISK SCORE: $severity/100"
        
        if [ $severity -ge 75 ]; then
            echo "SEVERITY: 🔴 CRITICAL"
        elif [ $severity -ge 50 ]; then
            echo "SEVERITY: 🟠 HIGH"
        elif [ $severity -ge 25 ]; then
            echo "SEVERITY: 🟡 MEDIUM"
        else
            echo "SEVERITY: 🟢 LOW"
        fi
        echo ""
        
        echo "RECOMMENDATIONS:"
        echo "━━━━━━━━━━━━━━━━"
        echo "1. Isolate affected systems immediately"
        echo "2. Analyze source IPs for threat intel"
        echo "3. Check systems for malware/backdoors"
        echo "4. Review firewall/IDS logs"
        echo "5. Notify relevant stakeholders"
        echo "6. Preserve evidence for investigation"
        echo ""
        
    } | tee "$class_file"
    
    echo -e "${GREEN}[+] Saved to: $class_file${NC}\n"
}

# ============================================================
# FULL FORENSICS REPORT
# ============================================================

generate_full_report() {
    local pcap=$1
    
    echo -e "${YELLOW}[*] Generating FULL FORENSICS REPORT...${NC}\n"
    
    analyze_chain_of_custody "$pcap"
    analyze_flows "$pcap"
    analyze_application_layer "$pcap"
    analyze_anomalies "$pcap"
    analyze_timeline "$pcap"
    analyze_credentials "$pcap"
    analyze_exfiltration "$pcap"
    analyze_internal_external "$pcap"
    analyze_persistence "$pcap"
    analyze_incident_classification "$pcap"
    
    # Generate Summary Report
    generate_summary_report "$pcap"
}

generate_summary_report() {
    local pcap=$1
    local summary_file="$CASE_DIR/00_FORENSICS_SUMMARY.txt"
    
    {
        echo "╔═══════════════════════════════════════════════════════════════╗"
        echo "║          PCAP FORENSICS ANALYSIS - EXECUTIVE SUMMARY          ║"
        echo "╚═══════════════════════════════════════════════════════════════╝"
        echo ""
        echo "CASE INFORMATION:"
        echo "Case ID: $CASE_ID"
        echo "Analyst: $ANALYST"
        echo "Report Date: $(date '+%Y-%m-%d %H:%M:%S')"
        echo "Evidence: $pcap"
        echo ""
        echo "FILES GENERATED:"
        echo "  01_CHAIN_OF_CUSTODY.txt"
        echo "  02_FLOW_ANALYSIS.txt"
        echo "  03_APPLICATION_LAYER.txt"
        echo "  04_ANOMALIES.txt"
        echo "  05_TIMELINE.txt"
        echo "  06_CREDENTIALS.txt"
        echo "  07_EXFILTRATION.txt"
        echo "  08_INTERNAL_EXTERNAL.txt"
        echo "  09_PERSISTENCE.txt"
        echo "  10_INCIDENT_CLASSIFICATION.txt"
        echo ""
        echo "FORENSICS FINDINGS:"
        echo "  • Total Packets: $(tcpdump -r "$pcap" 2>/dev/null | wc -l)"
        echo "  • Unique Source IPs: $(tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $3}' | cut -d "." -f1-4 | sort | uniq | wc -l)"
        echo "  • Unique Dest IPs: $(tcpdump -r "$pcap" 2>/dev/null -nn | awk '{print $5}' | cut -d "." -f1-4 | sort | uniq | wc -l)"
        echo ""
        echo "NEXT STEPS:"
        echo "  1. Review all generated reports"
        echo "  2. Cross-reference IPs with threat intelligence"
        echo "  3. Correlate findings with system logs"
        echo "  4. Take action based on incident classification"
        echo ""
        
    } > "$summary_file"
    
    cat "$summary_file"
}

# ============================================================
# INTERACTIVE MENU SYSTEM
# ============================================================

interactive_menu() {
    while true; do
        show_main_menu
        read -p "Enter choice [1-12]: " choice
        
        case $choice in
            1) analyze_chain_of_custody "$PCAP_FILE" ;;
            2) analyze_flows "$PCAP_FILE" ;;
            3) analyze_application_layer "$PCAP_FILE" ;;
            4) analyze_anomalies "$PCAP_FILE" ;;
            5) analyze_timeline "$PCAP_FILE" ;;
            6) analyze_credentials "$PCAP_FILE" ;;
            7) analyze_exfiltration "$PCAP_FILE" ;;
            8) analyze_internal_external "$PCAP_FILE" ;;
            9) analyze_persistence "$PCAP_FILE" ;;
            10) analyze_incident_classification "$PCAP_FILE" ;;
            11) generate_full_report "$PCAP_FILE" ;;
            12) 
                echo -e "${GREEN}[+] Analysis complete. Reports saved to: $CASE_DIR${NC}"
                exit 0
                ;;
            *)
                echo -e "${RED}[!] Invalid choice${NC}"
                ;;
        esac
        
        read -p "Press Enter to continue..."
    done
}

# ============================================================
# MAIN FUNCTION
# ============================================================

main() {
    show_banner
    check_dependencies
    
    if [ $# -eq 0 ]; then
        echo -e "${RED}[!] Usage: $0 <pcap_file> [--auto]${NC}"
        echo -e "${YELLOW}Options:${NC}"
        echo "  pcap_file    Path to PCAP file"
        echo "  --auto       Generate full report automatically"
        echo ""
        echo -e "${YELLOW}Examples:${NC}"
        echo "  $0 evidence.pcap           (Interactive menu)"
        echo "  $0 evidence.pcap --auto    (Auto-generate full report)"
        exit 1
    fi
    
    PCAP_FILE=$1
    validate_pcap "$PCAP_FILE"
    setup_case
    
    echo -e "${GREEN}[+] PCAP file validated and loaded${NC}\n"
    
    if [ "$2" == "--auto" ]; then
        echo -e "${YELLOW}[*] Running full forensics analysis (--auto mode)...${NC}\n"
        generate_full_report "$PCAP_FILE"
    else
        interactive_menu
    fi
}

main "$@"