import time
import sqlite3
import smtplib
import subprocess
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
from threading import Thread

# Initialize SQLite database
conn = sqlite3.connect("nids_logs.db")
cursor = conn.cursor()
cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        timestamp TEXT,
        attack_type TEXT,
        src_ip TEXT,
        details TEXT,
        action TEXT
    )
""")
conn.commit()

# Global dictionaries to track attacks
scan_attempts = defaultdict(deque)
arp_table = {}
blocked_ips = set()

# DDoS Detection Configuration
DDOS_CONFIG = {
    # Single IP thresholds
    'single_ip': {
        'threshold': 100,       # Packets per second
        'window': 1,            # Time window in seconds
        'action': 'block'      
    },
    
    # Multiple IPs thresholds (distributed attack)
    'multiple_ips': {
        'total_threshold': 1000, # Total packets per second
        'unique_ip_threshold': 50, # Minimum unique IPs
        'window': 5,            # Time window in seconds
        'action': 'alert'       
    },
    
    # Protocol-specific thresholds
    'protocols': {
        'UDP': {
            'threshold': 200,
            'window': 1,
            'action': 'block'
        },
        'ICMP': {
            'threshold': 100,
            'window': 1,
            'action': 'block'
        },
        'TCP': {
            'threshold': 500,
            'window': 1,
            'action': 'block'
        }
    }
}

# Traffic statistics storage
traffic_stats = {
    'ip_counts': defaultdict(lambda: deque(maxlen=1000)),
    'protocol_counts': defaultdict(lambda: deque(maxlen=1000)),
    'all_packets': deque(maxlen=10000),
    'last_cleanup': time.time()
}

# Email configuration
EMAIL_CONFIG = {
    'sender': "your_email@gmail.com",
    'receiver': "admin_email@yourdomain.com",
    'password': "your_app_password",
    'smtp_server': "smtp.gmail.com",
    'smtp_port': 587
}

# Function to send email alerts
def send_email_alert(subject, message):
    try:
        with smtplib.SMTP(EMAIL_CONFIG['smtp_server'], EMAIL_CONFIG['smtp_port']) as server:
            server.starttls()
            server.login(EMAIL_CONFIG['sender'], EMAIL_CONFIG['password'])
            body = f"Subject: [NIDS ALERT] {subject}\n\n{message}"
            server.sendmail(EMAIL_CONFIG['sender'], EMAIL_CONFIG['receiver'], body)
        print(f"[EMAIL] Alert sent: {subject}")
    except Exception as e:
        print(f"[ERROR] Email failed: {str(e)}")

# Function to log attacks
def log_attack(attack_type, src_ip, details, action):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(
        "INSERT INTO alerts VALUES (?, ?, ?, ?, ?)",
        (timestamp, attack_type, src_ip, details, action)
    )
    conn.commit()
    print(f"[LOG] {attack_type} - {src_ip} - {action} - {details}")

# IP blocking functions
def block_ip(ip):
    if ip not in blocked_ips:
        try:
            subprocess.run(
                ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
                check=True
            )
            blocked_ips.add(ip)
            log_attack("IP Blocked", ip, "Manual block", "Blocked")
            # Schedule unblock after 10 minutes
            Thread(target=unblock_ip_after_delay, args=(ip, 600)).start()
        except subprocess.CalledProcessError as e:
            print(f"[ERROR] Failed to block IP {ip}: {str(e)}")

def unblock_ip(ip):
    if ip in blocked_ips:
        try:
            subprocess.run(
                ["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                check=True
            )
            blocked_ips.remove(ip)
            log_attack("IP Unblocked", ip, "Manual unblock", "Unblocked")
        except subprocess.CalledProcessError as e:
            print(f"[ERROR] Failed to unblock IP {ip}: {str(e)}")

def unblock_ip_after_delay(ip, delay):
    time.sleep(delay)
    unblock_ip(ip)

# DDoS Detection Functions
def update_traffic_stats(packet):
    """Update traffic statistics for detection"""
    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    timestamp = time.time()
    protocol = 'OTHER'
    
    if packet.haslayer(TCP):
        protocol = 'TCP'
    elif packet.haslayer(UDP):
        protocol = 'UDP'
    elif packet.haslayer(ICMP):
        protocol = 'ICMP'
    
    # Update all tracking systems
    traffic_stats['ip_counts'][src_ip].append(timestamp)
    traffic_stats['protocol_counts'][protocol].append(timestamp)
    traffic_stats['all_packets'].append(timestamp)
    
    # Periodic cleanup of old data
    if timestamp - traffic_stats['last_cleanup'] > 60:
        cleanup_old_entries(timestamp)
        traffic_stats['last_cleanup'] = timestamp

def cleanup_old_entries(current_time):
    """Remove entries older than largest monitoring window"""
    max_window = max(
        DDOS_CONFIG['single_ip']['window'],
        DDOS_CONFIG['multiple_ips']['window'],
        max(p['window'] for p in DDOS_CONFIG['protocols'].values())
    )
    
    cutoff = current_time - max_window
    
    # Clean IP counts
    for ip in list(traffic_stats['ip_counts'].keys()):
        traffic_stats['ip_counts'][ip] = deque(
            t for t in traffic_stats['ip_counts'][ip] if t >= cutoff
        )
    
    # Clean protocol counts
    for proto in list(traffic_stats['protocol_counts'].keys()):
        traffic_stats['protocol_counts'][proto] = deque(
            t for t in traffic_stats['protocol_counts'][proto] if t >= cutoff
        )
    
    # Clean all packets
    traffic_stats['all_packets'] = deque(
        t for t in traffic_stats['all_packets'] if t >= cutoff
    )

def check_ddos_conditions():
    """Check all DDoS conditions"""
    current_time = time.time()
    alerts = []
    
    # Check single IP flood
    for ip, timestamps in traffic_stats['ip_counts'].items():
        window = DDOS_CONFIG['single_ip']['window']
        threshold = DDOS_CONFIG['single_ip']['threshold']
        
        count = sum(1 for t in timestamps if current_time - t <= window)
        if count >= threshold:
            alerts.append((
                "Single IP Flood",
                ip,
                f"{count} packets in {window} seconds",
                DDOS_CONFIG['single_ip']['action']
            ))
    
    # Check distributed attack
    multi_ip_config = DDOS_CONFIG['multiple_ips']
    window = multi_ip_config['window']
    
    total_packets = sum(1 for t in traffic_stats['all_packets'] 
                    if current_time - t <= window)
    unique_ips = sum(1 for ip in traffic_stats['ip_counts'] 
                 if any(current_time - t <= window 
                       for t in traffic_stats['ip_counts'][ip]))
    
    if (total_packets >= multi_ip_config['total_threshold'] and
        unique_ips >= multi_ip_config['unique_ip_threshold']):
        alerts.append((
            "Distributed Attack",
            "Multiple IPs",
            f"{total_packets} packets from {unique_ips} IPs in {window} seconds",
            multi_ip_config['action']
        ))
    
    # Check protocol-specific floods
    for proto, config in DDOS_CONFIG['protocols'].items():
        count = sum(1 for t in traffic_stats['protocol_counts'][proto]
                   if current_time - t <= config['window'])
        
        if count >= config['threshold']:
            alerts.append((
                f"{proto} Flood",
                "Multiple IPs",
                f"{count} {proto} packets in {config['window']} seconds",
                config['action']
            ))
    
    return alerts

# Other Detection Functions (Port Scan, ARP Spoof)
def detect_port_scan(packet):
    if packet.haslayer(TCP) and packet[TCP].flags == 2:  # SYN Packet
        src_ip = packet[IP].src
        timestamp = time.time()
        scan_attempts[src_ip].append(timestamp)
        
        # Remove old entries (3 second window)
        while scan_attempts[src_ip] and timestamp - scan_attempts[src_ip][0] > 3:
            scan_attempts[src_ip].popleft()
        
        if len(scan_attempts[src_ip]) > 5:  # More than 5 SYN packets in 3 seconds
            alert_msg = f"Port scan detected from {src_ip} ({len(scan_attempts[src_ip])} SYN packets)"
            log_attack("Port Scan", src_ip, alert_msg, "Blocked")
            block_ip(src_ip)
            send_email_alert("Port Scan Detected", alert_msg)

def detect_arp_spoof(packet):
    if packet.haslayer(ARP) and packet[ARP].op == 2:  # ARP Response
        src_ip = packet[ARP].psrc
        src_mac = packet[ARP].hwsrc
        
        if src_ip in arp_table and arp_table[src_ip] != src_mac:
            alert_msg = f"ARP spoofing: {src_ip} claims to be {src_mac} (was {arp_table[src_ip]})"
            log_attack("ARP Spoofing", src_ip, alert_msg, "Blocked")
            block_ip(src_ip)
            send_email_alert("ARP Spoofing Detected", alert_msg)
        
        arp_table[src_ip] = src_mac

# Main Packet Processing
def packet_callback(packet):
    # Update traffic statistics
    update_traffic_stats(packet)
    
    # Run all detection mechanisms
    if packet.haslayer(IP):
        detect_port_scan(packet)
        
    if packet.haslayer(ARP):
        detect_arp_spoof(packet)
    
    # Check DDoS conditions periodically (every 2 seconds)
    if not hasattr(packet_callback, 'last_ddos_check'):
        packet_callback.last_ddos_check = time.time()
    
    if time.time() - packet_callback.last_ddos_check >= 2:
        for alert in check_ddos_conditions():
            attack_type, src_ip, details, action = alert
            log_attack(attack_type, src_ip, details, action)
            
            if action == 'block' and src_ip != "Multiple IPs":
                block_ip(src_ip)
            
            send_email_alert(attack_type, f"{details}\nSource: {src_ip}\nAction: {action}")
        
        packet_callback.last_ddos_check = time.time()

# Initialize the system
def initialize_nids():
    print("[INFO] Initializing NIDS...")
    
    # Clear existing iptables rules (be careful with this in production)
    subprocess.run(["sudo", "iptables", "-F"])
    
    # Setup basic rate limiting
    subprocess.run([
        "sudo", "iptables", "-A", "INPUT", "-p", "tcp", "--syn",
        "-m", "connlimit", "--connlimit-above", "30", "-j", "DROP"
    ])
    
    print("[INFO] NIDS initialized. Starting monitoring...")

# Main execution
if __name__ == "__main__":
    initialize_nids()
    try:
        sniff(iface="eth0", prn=packet_callback, store=False)
    except KeyboardInterrupt:
        print("\n[INFO] Shutting down NIDS...")
        conn.close()
        print("[INFO] NIDS shutdown complete.")
