import socket
import sys

# List of common ports
COMMON_PORTS = {
    21: "FTP",           
    22: "SSH",           
    23: "Telnet",        
    25: "SMTP",          
    53: "DNS",           
    80: "HTTP",          
    110: "POP3",        
    143: "IMAP",         
    443: "HTTPS",        
    445: "SMB",          
    3306: "MySQL",       
    3389: "RDP",         
    5432: "PostgreSQL", 
    8080: "HTTP-Alt",    
    8443: "HTTPS-Alt"
}


def scan_port(target_ip, port, timeout=1):
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        
        result = sock.connect_ex((target_ip, port))
        
        sock.close()
        
        return result == 0
        
    except socket.gaierror:
        print(f"[!] Error: Could not resolve hostname {target_ip}")
        return False
    except socket.error as e:
        print(f"[!] Socket error on port {port}: {e}")
        return False


def grab_banner(target_ip, port, timeout=2):

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target_ip, port))
        
        if port in [80, 8080, 443, 8443]:
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        
        banner = sock.recv(1024)
        sock.close()
    
        return banner.decode('utf-8', 'ignore').strip()
        
    except:
        return None


def scan_target(target, port_list=None):
    
    print(f"\n[*] Starting port scan on {target}")
    print("[*] This may take a few moments...\n")
    
    # Resolve hostname to IP address
    try:
        target_ip = socket.gethostbyname(target)
        print(f"[+] Resolved {target} to {target_ip}")
    except socket.gaierror:
        print(f"[!] Error: Could not resolve {target}")
        return {"error": "Could not resolve target"}
    
    if port_list is None:
        ports_to_scan = COMMON_PORTS
    else:
        ports_to_scan = {p: COMMON_PORTS.get(p, "Unknown") for p in port_list}
    
    open_ports = []
    
    # Scan each port
    for port, service in ports_to_scan.items():
        sys.stdout.write(f"\r[*] Scanning port {port}...    ")
        sys.stdout.flush()
        
        if scan_port(target_ip, port):
            banner = grab_banner(target_ip, port)
            
            port_info = {
                "port": port,
                "service": service,
                "banner": banner if banner else "No banner"
            }
            open_ports.append(port_info)
            
            print(f"\r[+] Port {port} ({service}) is OPEN", end="")
            if banner:
                banner_preview = banner[:60] + "..." if len(banner) > 60 else banner
                print(f" - Banner: {banner_preview}")
            else:
                print()
    
    print("\n[*] Port scan complete!\n")
    
    return {
        "target": target,
        "target_ip": target_ip,
        "open_ports": open_ports,
        "total_open": len(open_ports)
    }

if __name__ == "__main__":
    results = scan_target("scanme.nmap.org")
    
    print("\n=== SCAN RESULTS ===")
    print(f"Target: {results['target']} ({results['target_ip']})")
    print(f"Open Ports Found: {results['total_open']}")
    
    for port_info in results['open_ports']:
        print(f"\n  Port {port_info['port']} - {port_info['service']}")
        print(f"    Banner: {port_info['banner']}")
