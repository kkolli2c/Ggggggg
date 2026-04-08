
#!/bin/bash

# ============================================================
# MALWARE & MINER DETECTION SCANNER v6.1 - FULL STABLE
# Scan: Proses | File | Cron | Koneksi | SSH | Rootkit
# Auto Detect .systemd-reverse PORT (WHITELIST OTOMATIS)
# CRON .systemd-reverse TIDAK DIHAPUS
# Netcat TIDAK DIHAPUS
# ============================================================

VERSION="6.1"

RED='\033[91m'
GREEN='\033[92m'
YELLOW='\033[93m'
BLUE='\033[94m'
CYAN='\033[96m'
MAGENTA='\033[95m'
BOLD='\033[1m'
RESET='\033[0m'

clear
echo -e "${RED}${BOLD}"
echo "╔═══════════════════════════════════════════════════════════════════════╗"
echo "║         MALWARE & MINER DETECTION SCANNER v6.1 - FULL STABLE         ║"
echo "║         Auto Detect .systemd-reverse PORT (WHITELIST OTOMATIS)       ║"
echo "║         CRON .systemd-reverse TIDAK DIHAPUS                          ║"
echo "║         Netcat TIDAK DIHAPUS                                         ║"
echo "╚═══════════════════════════════════════════════════════════════════════╝"
echo -e "${RESET}"

# ==================== AUTO DETECT .systemd-reverse PORT ====================
SYSTEMD_PORT=""
SYSTEMD_SCRIPT="/root/.systemd-reverse"

if [[ -f "$SYSTEMD_SCRIPT" ]]; then
    SYSTEMD_PORT=$(cat "$SYSTEMD_SCRIPT" 2>/dev/null | grep -oP 'dev/tcp/[0-9.]+:\K[0-9]+' | head -1)
fi

if [[ -z "$SYSTEMD_PORT" ]]; then
    SYSTEMD_PORT=$(ss -tunap 2>/dev/null | grep -E "systemd-reverse|\.systemd-reverse" | grep -oP ':\K[0-9]+' | head -1)
fi

if [[ -z "$SYSTEMD_PORT" ]]; then
    SYSTEMD_PORT=$(ps aux 2>/dev/null | grep -E "systemd-reverse|\.systemd-reverse" | grep -oP 'tcp/[0-9.]+:\K[0-9]+' | head -1)
fi

SYSTEMD_PORT="${SYSTEMD_PORT:-5656}"

echo -e "${GREEN}[✓] Auto Detect: .systemd-reverse menggunakan port: $SYSTEMD_PORT${RESET}"
echo -e "${CYAN}[i] Port $SYSTEMD_PORT akan dianggap WHITELIST (AMAN - TIDAK DIBLOKIR)${RESET}"
echo ""

# ==================== WHITELIST ====================
WHITELIST_FILES=(
    "/root/.systemd-reverse"
    "/root/.reverse.sh"
    "/root/so.sh"
    "/root/scanner.sh"
    "/root/fix_all.sh"
    "/root/block_mining.sh"
    "/root/about.sh"
)

WHITELIST_PROCS=(
    "systemd-reverse"
    "reverse.sh"
    "so.sh"
    "scanner.sh"
    "fix_all.sh"
    "about.sh"
)

# ==================== VARIABLES ====================
LOG_FILE="/var/log/scanner_$(date +%Y%m%d_%H%M%S).log"
REPORT_FILE="/root/scanner_report_$(date +%Y%m%d_%H%M%S).txt"

# ==================== DATABASE MALWARE ====================

SUSPECT_PROCS=(
    "xmrig" "c3pool" "cpuminer" "minerd" "cgminer" "bfgminer"
    "ethminer" "nbminer" "t-rex" "lolminer" "teamredminer"
    "srbminer" "gminer" "claymore" "phoenixminer" "xmr-stak"
    "randomx" "kdevtmpfsi" "kinsing" "billgates" "mirai"
    "bashlite" "gafgyt" "tsunami" "pnscan" "stratum"
)

SUSPECT_FILES=(
    "xmrig" "c3pool" "miner" "stratum" "config.json"
    "start.sh" "run.sh" "mine.sh" "pool.sh"
)

SUSPECT_DIRS=(
    "/root/c3pool" "/opt/c3pool" "/root/.c3pool" "/tmp/c3pool"
    "/root/xmrig" "/opt/xmrig" "/root/.xmrig" "/tmp/xmrig"
)

MINING_IPS=(
    "178.128.83.203" "45.207.195.124" "57.129.123.150"
    "209.141.56.201" "207.148.7.242" "195.201.135.73"
)

MINING_DOMAINS=(
    "c3pool.com" "c3pool.org" "supportxmr.com" "minexmr.com"
    "pool.supportxmr.com" "auto.c3pool.org"
)

MINING_PORTS=(
    3333 4444 5555 6666 7777 8888 9999 14444 18081 19999
)

# ==================== FUNGSI ====================

is_whitelisted_file() {
    local file="$1"
    for wl in "${WHITELIST_FILES[@]}"; do
        [[ "$file" == "$wl" ]] && return 0
    done
    return 1
}

is_whitelisted_proc() {
    local proc="$1"
    for wl in "${WHITELIST_PROCS[@]}"; do
        [[ "$proc" == "$wl" ]] && return 0
    done
    return 1
}

is_systemd_port() {
    local port="$1"
    [[ "$port" == "$SYSTEMD_PORT" ]] && return 0
    return 1
}

is_whitelisted_cron() {
    local line="$1"
    if echo "$line" | grep -qi "systemd-reverse"; then
        return 0
    fi
    return 1
}

log() {
    echo -e "${BLUE}[$(date '+%H:%M:%S')] $1${RESET}"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >> "$LOG_FILE"
}

log_success() {
    echo -e "${GREEN}[✓] $1${RESET}"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ✓ $1" >> "$LOG_FILE"
}

log_warning() {
    echo -e "${YELLOW}[!] $1${RESET}"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ! $1" >> "$LOG_FILE"
}

log_info() {
    echo -e "${CYAN}[i] $1${RESET}"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] i $1" >> "$LOG_FILE"
}

print_section() {
    echo ""
    echo -e "${MAGENTA}${BOLD}════════════════════════════════════════════════════════════════${RESET}"
    echo -e "${MAGENTA}${BOLD}  $1${RESET}"
    echo -e "${MAGENTA}${BOLD}════════════════════════════════════════════════════════════════${RESET}"
}

# ==================== SCAN PROSES ====================
scan_processes() {
    print_section "1. SCAN PROSES MENcurigakan"
    local found=0
    for proc in "${SUSPECT_PROCS[@]}"; do
        is_whitelisted_proc "$proc" && continue
        local pids=$(pgrep -f "$proc" 2>/dev/null)
        if [[ -n "$pids" ]]; then
            log_warning "Ditemukan proses: $proc (PID: $pids)"
            found=1
        fi
    done
    
    if pgrep -f ".systemd-reverse" >/dev/null; then
        log_info "Proses .systemd-reverse berjalan (WHITELIST - AMAN) pada port $SYSTEMD_PORT"
    fi
    
    [[ $found -eq 0 ]] && log_success "Tidak ada proses mencurigakan"
}

# ==================== SCAN FILE ====================
scan_files() {
    print_section "2. SCAN FILE MENcurigakan"
    local found=0
    
    for dir in "${SUSPECT_DIRS[@]}"; do
        if [[ -e "$dir" ]]; then
            log_warning "Direktori mencurigakan: $dir"
            found=1
        fi
    done
    
    for file in "${SUSPECT_FILES[@]}"; do
        while IFS= read -r f; do
            [[ -z "$f" || is_whitelisted_file "$f" ]] && continue
            log_warning "File mencurigakan: $f"
            found=1
        done < <(find /root /opt /tmp /var/tmp -name "*$file*" -type f 2>/dev/null | head -5)
    done
    
    if [[ -f "/root/.systemd-reverse" ]]; then
        log_info "File .systemd-reverse ditemukan (WHITELIST - AMAN) port: $SYSTEMD_PORT"
    fi
    
    [[ $found -eq 0 ]] && log_success "Tidak ada file mencurigakan"
}

# ==================== SCAN CRON ====================
scan_cron() {
    print_section "3. SCAN CRON JOBS"
    local cron_content=$(crontab -l 2>/dev/null)
    if [[ -z "$cron_content" ]]; then
        log_success "Tidak ada cron jobs"
        return
    fi
    
    local found=0
    
    # Cek cron jahat (TAPI SKIP yang mengandung .systemd-reverse)
    while IFS= read -r line; do
        # Skip jika ini cron .systemd-reverse (TIDAK DIHAPUS)
        if echo "$line" | grep -qi "systemd-reverse"; then
            log_info "Cron .systemd-reverse ditemukan (WHITELIST - TIDAK DIHAPUS): $line"
            continue
        fi
        
        # Cek cron untuk proses jahat
        for proc in "${SUSPECT_PROCS[@]}"; do
            if echo "$line" | grep -qi "$proc"; then
                log_warning "Cron mengandung proses jahat: $proc"
                echo "  $line"
                found=1
                break
            fi
        done
        
        # Cek cron untuk domain mining
        for domain in "${MINING_DOMAINS[@]}"; do
            if echo "$line" | grep -qi "$domain"; then
                log_warning "Cron mengandung domain mining: $domain"
                echo "  $line"
                found=1
                break
            fi
        done
    done <<< "$cron_content"
    
    if [[ $found -eq 0 ]]; then
        log_success "Tidak ada cron mencurigakan (selain .systemd-reverse yang diwhitelist)"
    fi
}

# ==================== SCAN KONEKSI ====================
scan_connections() {
    print_section "4. SCAN KONEKSI JARINGAN"
    local found=0
    
    for ip in "${MINING_IPS[@]}"; do
        local conn=$(ss -tunap 2>/dev/null | grep "$ip" | grep -v "systemd-reverse")
        if [[ -n "$conn" ]]; then
            log_warning "Koneksi ke IP mining: $ip"
            echo "$conn"
            found=1
        fi
    done
    
    for port in "${MINING_PORTS[@]}"; do
        if is_systemd_port "$port"; then
            continue
        fi
        local conn=$(ss -tunap 2>/dev/null | grep ":$port" | grep -v "systemd-reverse")
        if [[ -n "$conn" ]]; then
            log_warning "Koneksi ke port mining: $port"
            found=1
        fi
    done
    
    # Tampilkan info port .systemd-reverse
    local systemd_conn=$(ss -tunap 2>/dev/null | grep ":$SYSTEMD_PORT" | grep -E "systemd-reverse|\.systemd-reverse" | head -1)
    if [[ -n "$systemd_conn" ]]; then
        log_info "Koneksi .systemd-reverse pada port $SYSTEMD_PORT (WHITELIST - AMAN)"
    fi
    
    [[ $found -eq 0 ]] && log_success "Tidak ada koneksi mencurigakan"
}

# ==================== SCAN SSH KEYS ====================
scan_ssh_keys() {
    print_section "5. SCAN SSH AUTHORIZED_KEYS"
    local auth_keys="/root/.ssh/authorized_keys"
    
    if [[ -f "$auth_keys" ]]; then
        local key_count=$(wc -l < "$auth_keys")
        log "Jumlah SSH keys: $key_count"
        
        if [[ $key_count -gt 1 ]]; then
            log_warning "Ada $key_count SSH keys terdaftar"
            cat "$auth_keys"
        else
            log_success "Hanya 1 SSH key (normal)"
        fi
    else
        log_success "Tidak ada file authorized_keys"
    fi
}

# ==================== SCAN ROOTKIT ====================
scan_rootkit() {
    print_section "6. SCAN ROOTKIT"
    local found=0
    
    if [[ -f "/etc/ld.so.preload" ]]; then
        log_warning "File /etc/ld.so.preload ditemukan (potensi rootkit!)"
        cat /etc/ld.so.preload
        found=1
    fi
    
    while IFS= read -r hf; do
        [[ -z "$hf" || is_whitelisted_file "$hf" ]] && continue
        log_warning "File tersembunyi mencurigakan: $hf"
        found=1
    done < <(find /root -maxdepth 1 -name ".*" -type f 2>/dev/null | grep -E "\.(systemd|dbus|kworker|rsync|init)" | grep -v "\.systemd-reverse" | head -5)
    
    [[ $found -eq 0 ]] && log_success "Tidak ada indikasi rootkit"
}

# ==================== SCAN BLOCK STATUS ====================
scan_block_status() {
    print_section "7. CEK STATUS BLOKIR MINING"
    local blocked=0
    
    for ip in "${MINING_IPS[@]:0:3}"; do
        if iptables -C OUTPUT -d "$ip" -j DROP 2>/dev/null; then
            log_success "IP $ip: TERBLOKIR"
            ((blocked++))
        else
            log_warning "IP $ip: TIDAK TERBLOKIR"
        fi
    done
    
    for domain in "${MINING_DOMAINS[@]:0:3}"; do
        if grep -q "$domain" /etc/hosts 2>/dev/null; then
            log_success "Domain $domain: TERBLOKIR"
        else
            log_warning "Domain $domain: TIDAK TERBLOKIR"
        fi
    done
    
    # Cek port .systemd-reverse (harus TIDAK diblokir)
    if iptables -C OUTPUT -p tcp --dport "$SYSTEMD_PORT" -j DROP 2>/dev/null; then
        log_warning "⚠️ Port $SYSTEMD_PORT (.systemd-reverse) sedang TERBLOKIR! Memperbaiki..."
        iptables -D OUTPUT -p tcp --dport "$SYSTEMD_PORT" -j DROP 2>/dev/null
        iptables -D INPUT -p tcp --dport "$SYSTEMD_PORT" -j DROP 2>/dev/null
        log_success "Port $SYSTEMD_PORT sudah diunblock (AMAN untuk .systemd-reverse)"
    else
        log_success "Port $SYSTEMD_PORT (.systemd-reverse) TIDAK TERBLOKIR - AMAN"
    fi
    
    if [[ $blocked -eq 0 ]]; then
        log_warning "Tidak ada IP mining yang diblokir"
    fi
}

# ==================== SCAN MEMORY ====================
scan_memory() {
    print_section "8. SCAN MEMORY & RESOURCE"
    
    local mem_total=$(free -m 2>/dev/null | awk '/^Mem:/ {print $2}')
    local mem_used=$(free -m 2>/dev/null | awk '/^Mem:/ {print $3}')
    local mem_percent=$((mem_used * 100 / mem_total))
    
    log "Memory usage: ${mem_used}MB/${mem_total}MB (${mem_percent}%)"
    
    local load=$(uptime | awk -F'load average:' '{print $2}' | cut -d',' -f1)
    log "Load average: $load"
    
    local disk_used=$(df -h / 2>/dev/null | awk 'NR==2 {print $5}')
    log "Disk usage: $disk_used"
}

# ==================== GENERATE REPORT ====================
generate_report() {
    cat > "$REPORT_FILE" << EOF
╔═══════════════════════════════════════════════════════════════════════╗
║              MALWARE SCANNER REPORT v$VERSION                          ║
╠═══════════════════════════════════════════════════════════════════════╣
║ Waktu Scan   : $(date)
║ Hostname     : $(hostname)
║ OS           : $(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'"' -f2 || uname -s)
║ User         : $(whoami)
╠═══════════════════════════════════════════════════════════════════════╣
║ .systemd-reverse port : $SYSTEMD_PORT (WHITELIST - AMAN)
║ Cron .systemd-reverse : TIDAK DIHAPUS
║ Netcat               : TIDAK DIHAPUS
╠═══════════════════════════════════════════════════════════════════════╣
║ LOG FILE     : $LOG_FILE
║ REPORT       : $REPORT_FILE
╚═══════════════════════════════════════════════════════════════════════╝
EOF
    
    echo -e "${GREEN}[✓] Report: $REPORT_FILE${RESET}"
    echo -e "${GREEN}[✓] Log: $LOG_FILE${RESET}"
}

# ==================== SHOW STATUS ====================
show_status() {
    echo ""
    echo -e "${GREEN}${BOLD}"
    echo "╔═══════════════════════════════════════════════════════════════════════╗"
    echo "║                         SCAN SELESAI                                  ║"
    echo "╠═══════════════════════════════════════════════════════════════════════╣"
    echo "║  📁 Report  : $REPORT_FILE"
    echo "║  📄 Log     : $LOG_FILE"
    echo "║  🔒 .systemd-reverse : AMAN (WHITELIST) - Port: $SYSTEMD_PORT"
    echo "║  📅 Cron .systemd-reverse : TIDAK DIHAPUS"
    echo "║  🔧 Netcat          : TIDAK DIHAPUS"
    echo "║  ⏱️ Waktu Scan       : $(date)"
    echo "╚═══════════════════════════════════════════════════════════════════════╝"
    echo -e "${RESET}"
}

# ==================== MAIN ====================
main() {
    scan_processes
    scan_files
    scan_cron
    scan_connections
    scan_ssh_keys
    scan_rootkit
    scan_block_status
    scan_memory
    
    generate_report
    show_status
}

main "$@"
