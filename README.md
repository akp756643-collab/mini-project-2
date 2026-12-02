# mini-project-2
Master Automated Assessment &amp; Evidence Collection Script

Bash
#!/bin/bash
# ==============================================================================
# Project: Network Discovery, Enumeration & FTP Security Testing
# Purpose: Automated Evidence Gathering & Structured Assessment Workflow
# ==============================================================================

TARGET="<TARGET_IP>"
WORKDIR="assessment_evidence_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$WORKDIR"/{nmap,enum,ftp,unknown_service}

echo "[*] Assessment Target: $TARGET" | tee "$WORKDIR/scope.txt"
echo "[*] Start Time: $(date)" | tee -a "$WORKDIR/scope.txt"

# ------------------------------------------------------------------------------
# TASK 1: Passive OSINT / Shodan CLI Verification (Optional if using Web UI)
# ------------------------------------------------------------------------------
# Requires: shodan init <YOUR_API_KEY>
echo "[+] Running Shodan host lookup..."
shodan host "$TARGET" | tee "$WORKDIR/shodan_host_info.txt"

# ------------------------------------------------------------------------------
# TASK 2: Host & Port Discovery (Progressive Nmap Methodology)
# ------------------------------------------------------------------------------
echo "[+] Step 2.1: Basic Top-1000 TCP SYN Scan (Fast Triage)"
sudo nmap -sS -T4 -Pn "$TARGET" -oN "$WORKDIR/nmap/01_basic_scan.txt"

echo "[+] Step 2.2: Full 65,535 TCP Port Scan (Complete Exposure)"
sudo nmap -p- -sS -T4 -Pn "$TARGET" -oN "$WORKDIR/nmap/02_full_tcp_scan.txt"

# Extract open ports dynamically for targeted deep scanning
OPEN_PORTS=$(grep -E "^[0-9]+/tcp\s+open" "$WORKDIR/nmap/02_full_tcp_scan.txt" | cut -d'/' -f1 | tr '\n' ',' | sed 's/,$//')
echo "[*] Discovered Open TCP Ports: $OPEN_PORTS"

echo "[+] Step 2.3: Service Version (-sV), Default Scripts (-sC) & OS Detection (-O)"
sudo nmap -p "$OPEN_PORTS" -sV -sC -O -Pn "$TARGET" -oA "$WORKDIR/nmap/03_service_os_scan"

# ------------------------------------------------------------------------------
# TASK 4: Service Enumeration (Conditional Based on Open Ports)
# ------------------------------------------------------------------------------
# Web Enumeration (Ports 80, 443, 8080)
if echo "$OPEN_PORTS" | grep -qE "\b(80|443|8080)\b"; then
    echo "[+] Enumerating HTTP/Web Services..."
    curl -I -s "http://$TARGET" | tee "$WORKDIR/enum/http_headers.txt"
    whatweb "http://$TARGET" | tee "$WORKDIR/enum/whatweb.txt"
    # Directory brute-forcing (adjust wordlist path as needed)
    gobuster dir -u "http://$TARGET" -w /usr/share/wordlists/dirb/common.txt -q -o "$WORKDIR/enum/gobuster_80.txt"
fi

# SMB Enumeration (Port 445)
if echo "$OPEN_PORTS" | grep -qE "\b445\b"; then
    echo "[+] Enumerating SMB Services..."
    enum4linux -a "$TARGET" | tee "$WORKDIR/enum/enum4linux.txt"
    smbclient -L "//$TARGET/" -N | tee "$WORKDIR/enum/smb_shares.txt"
fi

# ------------------------------------------------------------------------------
# TASK 5: FTP Assessment & Controlled Validation (Port 21)
# ------------------------------------------------------------------------------
if echo "$OPEN_PORTS" | grep -qE "\b21\b"; then
    echo "[+] Running Nmap FTP NSE Vulnerability & Anon Check..."
    nmap -p 21 --script=ftp-anon,ftp-bounce,ftp-syst,ftp-vsftpd-backdoor,ftp-proftpd-backdoor "$TARGET" -oN "$WORKDIR/ftp/ftp_nse.txt"
    
    echo "[+] Performing Controlled Non-Destructive Anonymous FTP Validation..."
    ftp -inv "$TARGET" << EOF | tee "$WORKDIR/ftp/ftp_manual_session.txt"
user anonymous anonymous@lab.local
pwd
ls -la
passive
ls -la
quit
EOF
fi

# ------------------------------------------------------------------------------
# TASK 7: Unknown Service Investigation (e.g., Port 8080/tcp)
# ------------------------------------------------------------------------------
if echo "$OPEN_PORTS" | grep -qE "\b8080\b"; then
    echo "[+] Investigating Unknown Service on 8080/tcp..."
    nmap -p 8080 -sV --version-intensity 9 --script=banner,http-title,http-headers,http-methods "$TARGET" -oN "$WORKDIR/unknown_service/8080_probe.txt"
    curl -i -s -X OPTIONS "http://$TARGET:8080/" | tee "$WORKDIR/unknown_service/8080_http_options.txt"
fi


Upload Validation (Only if authorized in an intentionally vulnerable lab):
Bash

echo "Authorized Security Assessment Test File - $(date)" > validation_test.txt
put validation_test.txt
ls -la
delete validation_test.txt   # Clean up immediately to leave target intact

echo "[*] Assessment Complete. All artifacts saved to $WORKDIR/"


Unknown Service Investigation (8080/tcp)
Bash

# Step 1: High-intensity Nmap version & banner probe
nmap -p 8080 -sV --version-intensity 9 --script=banner,http-title,http-server-header <TARGET_IP>

# Step 2: Raw socket banner grab (works even if the service is NOT HTTP)
nc -nv -w 3 <TARGET_IP> 8080

# Step 3: HTTP protocol-aware probe (if raw socket or Nmap suggests HTTP/REST)
curl -i -s -L http://<TARGET_IP>:8080/


