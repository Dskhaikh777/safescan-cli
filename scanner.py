import argparse
import sys
from urllib.parse import urlparse
from datetime import datetime

# Import our custom modules
import port_scanner
import http_checker
import ssl_checker
import report_generator

EXIT_SUCCESS = 0          # Scan completed successfully (findings may exist, but scan ran)
EXIT_INPUT_ERROR = 1      # User input or validation error (bad target, missing args)
EXIT_RUNTIME_ERROR = 2    # Network, scan, or unexpected runtime error


def print_banner():
    
    banner = """
    ===============================================================

                            SafeScan-CLI v1.0

                Educational Vulnerability Scanning Tool
                    Authorized Security Testing Only

    ===============================================================
    """
    print(report_generator.Colors.CYAN + banner + report_generator.Colors.ENDC)


def normalize_target(target):
    
    # Check if the target already has a scheme (http:// or https://)
    if not target.startswith(('http://', 'https://')):
        target_with_scheme = f"http://{target}"
    else:
        target_with_scheme = target
    
    parsed = urlparse(target_with_scheme)
    
    target_host = parsed.netloc or parsed.path  
    
    if not target_host:
        target_host = target.split('/')[0]  
    
    # Remove port number if present (e.g., "example.com:8080" -> "example.com")
    if ':' in target_host:
        target_host = target_host.split(':')[0]
    
    return {
        'target_host': target_host,      # For port_scanner and ssl_checker
        'target_url': target_with_scheme, # For http_checker
        'scheme': parsed.scheme           # http or https
    }


def validate_target(target):
    
    import re
    
    # ERROR TYPE 1: Empty or whitespace-only input
    if not target or not target.strip():
        return False, "Target cannot be empty. Please provide a hostname or IP address."
    
    target = target.strip()
    
    # ERROR TYPE 2: Obviously incomplete URL
    if target in ['http://', 'https://', 'http', 'https']:
        return False, "Invalid target. Please provide a complete hostname or URL (e.g., 'example.com' or 'http://example.com')."
    
    # Extract hostname from URL if provided
    if target.startswith(('http://', 'https://')):
        parsed = urlparse(target)
        hostname = parsed.netloc
        if not hostname:
            return False, f"Invalid URL format: '{target}'. Missing hostname after protocol."
    else:
        # Remove port if present for validation
        hostname = target.split(':')[0]
    
    # ERROR TYPE 3: Invalid characters in hostname
    if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$', hostname):
        return False, f"Invalid hostname format: '{hostname}'. Hostnames can only contain letters, numbers, dots, and hyphens."
    
    # ERROR TYPE 4: Suspiciously short hostname
    if len(hostname) < 2:
        return False, f"Hostname '{hostname}' is too short. Please check your input."
    
    # All validation passed
    return True, None


def main():
    
    parser = argparse.ArgumentParser(
        description="SafeScan-CLI - A learning tool for cybersecurity",
        epilog="Example: python scanner.py --target example.com --all"
    )
    
    # Required argument: target to scan
    parser.add_argument(
        '-t', '--target',
        required=True,
        help='Target hostname or IP address (e.g., example.com or 192.168.1.1)'
    )
    
    # Scan type options 
    scan_group = parser.add_argument_group('Scan Options')
    scan_group.add_argument(
        '-p', '--port-scan',
        action='store_true',
        help='Perform port scanning to find open ports'
    )
    scan_group.add_argument(
        '-w', '--http-check',
        action='store_true',
        help='Check HTTP security headers and configurations'
    )
    scan_group.add_argument(
        '-s', '--ssl-check',
        action='store_true',
        help='Verify SSL/TLS certificate and configuration'
    )
    scan_group.add_argument(
        '-a', '--all',
        action='store_true',
        help='Run all available scans (port, HTTP, SSL)'
    )
    
    # Output options
    output_group = parser.add_argument_group('Output Options')
    output_group.add_argument(
        '-o', '--output',
        help='Save report to file (e.g., report.txt)'
    )
    output_group.add_argument(
        '-f', '--format',
        choices=['text', 'json'],
        default='text',
        help='Report format: text (default) or json'
    )
    
    # Parse the arguments
    args = parser.parse_args()
    
    print_banner()
    
    is_valid, error_message = validate_target(args.target)
    if not is_valid:
        print(f"\n{report_generator.Colors.RED}{report_generator.Colors.BOLD}[!] Invalid Target{report_generator.Colors.ENDC}")
        print(f"{report_generator.Colors.RED}    {error_message}{report_generator.Colors.ENDC}\n")
        sys.exit(EXIT_INPUT_ERROR) 
    
    try:
        normalized = normalize_target(args.target)
        target_host = normalized['target_host']
        target_url = normalized['target_url']
    except Exception as e:
        print(f"\n{report_generator.Colors.RED}{report_generator.Colors.BOLD}[!] Error Processing Target{report_generator.Colors.ENDC}")
        print(f"{report_generator.Colors.RED}    Could not process target '{args.target}'{report_generator.Colors.ENDC}")
        print(f"{report_generator.Colors.YELLOW}    Tip: Try using a simpler format like 'example.com'{report_generator.Colors.ENDC}\n")
        sys.exit(EXIT_INPUT_ERROR) 
    
    # Show user what we're scanning
    print(f"\n{report_generator.Colors.BOLD}Target Information:{report_generator.Colors.ENDC}")
    print(f"  Original input: {args.target}")
    print(f"  Hostname/IP:    {target_host} (for port & SSL scans)")
    print(f"  URL:            {target_url} (for HTTP checks)")
    
    
    if not (args.port_scan or args.http_check or args.ssl_check or args.all):
        print(f"{report_generator.Colors.RED}[!] Error: Please specify at least one scan type{report_generator.Colors.ENDC}")
        print(f"{report_generator.Colors.YELLOW}    Use --all for all scans, or choose specific scans:{report_generator.Colors.ENDC}")
        print("    --port-scan    : Scan for open ports")
        print("    --http-check   : Check HTTP security")
        print("    --ssl-check    : Verify SSL/TLS certificate")
        sys.exit(EXIT_INPUT_ERROR)
    
    
    print(f"\n{report_generator.Colors.YELLOW}{report_generator.Colors.BOLD}[!] IMPORTANT REMINDER:{report_generator.Colors.ENDC}")
    print(f"{report_generator.Colors.YELLOW}   Only scan systems you own or have explicit permission to test.{report_generator.Colors.ENDC}")
    print(f"{report_generator.Colors.YELLOW}   Unauthorized scanning may be illegal in your jurisdiction.{report_generator.Colors.ENDC}\n")
    
    # Get user confirmation
    try:
        confirmation = input(f"{report_generator.Colors.BOLD}Do you have permission to scan {target_host}? (yes/no): {report_generator.Colors.ENDC}").strip().lower()
        if confirmation not in ['yes', 'y']:
            print(f"\n{report_generator.Colors.RED}Scan cancelled by user.{report_generator.Colors.ENDC}")
            sys.exit(EXIT_SUCCESS)  
    except KeyboardInterrupt:
        print(f"\n\n{report_generator.Colors.RED}Scan cancelled by user.{report_generator.Colors.ENDC}")
        sys.exit(EXIT_SUCCESS)  
    

    scan_results = {
        "port_scan": None,
        "http_check": None,
        "ssl_check": None
    }
    
    scan_start_time = datetime.now()
    
    print(f"\n{'='*70}")
    print(f"{report_generator.Colors.BOLD}SCANNING: {target_host}{report_generator.Colors.ENDC}")
    print(f"{report_generator.Colors.CYAN}Started: {scan_start_time.strftime('%Y-%m-%d %H:%M:%S')}{report_generator.Colors.ENDC}")
    print(f"{'='*70}\n")
    try:
        if args.port_scan or args.all:
            print(f"{report_generator.Colors.BOLD}[ PORT SCAN ]{report_generator.Colors.ENDC}")
            print(f"{'-'*70}")
            
            try:
                scan_results["port_scan"] = port_scanner.scan_target(target_host)
                
                if scan_results["port_scan"] and "open_ports" in scan_results["port_scan"]:
                    scan_results["port_scan"]["findings"] = []
                    for port_info in scan_results["port_scan"]["open_ports"]:
                        # Flag potentially dangerous services
                        dangerous_ports = {
                            23: ("Telnet", "Unencrypted remote access - VERY DANGEROUS", "High"),
                            21: ("FTP", "Unencrypted file transfer - consider SFTP", "Medium"),
                            3306: ("MySQL", "Database exposed - should be internal only", "High"),
                            3389: ("RDP", "Remote Desktop - common attack target", "Medium"),
                            445: ("SMB", "File sharing - often exploited", "Medium")
                        }
                        
                        if port_info["port"] in dangerous_ports:
                            service_name, description, severity = dangerous_ports[port_info["port"]]
                            finding = {
                                "type": "Potentially Dangerous Service",
                                "severity": severity,
                                "detail": f"Port {port_info['port']} ({service_name}) is open",
                                "description": description,
                                "recommendation": f"Ensure {service_name} is necessary and properly secured"
                            }
                            scan_results["port_scan"]["findings"].append(finding)
            
            except Exception as e:
                # ERROR HANDLING: Port scan failures
                error_msg = str(e).lower()
                
                if "name or service not known" in error_msg or "nodename nor servname provided" in error_msg:
                    # ERROR TYPE: DNS Resolution Failure
                    print(f"{report_generator.Colors.YELLOW}[!] Could not resolve hostname: {target_host}{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    Check that the hostname is correct and accessible{report_generator.Colors.ENDC}")
                elif "timed out" in error_msg:
                    # ERROR TYPE: Network Timeout
                    print(f"{report_generator.Colors.YELLOW}[!] Network timeout while scanning ports{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    This could indicate a firewall or network issue{report_generator.Colors.ENDC}")
                else:
                    # ERROR TYPE: Other port scan errors
                    print(f"{report_generator.Colors.YELLOW}[!] Port scan encountered an error{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    {error_msg}{report_generator.Colors.ENDC}")
                
                scan_results["port_scan"] = {"error": str(e), "findings": []}
        
        if args.http_check or args.all:
            print(f"\n{report_generator.Colors.BOLD}[ HTTP SECURITY CHECK ]{report_generator.Colors.ENDC}")
            print(f"{'-'*70}")
            
            try:
                scan_results["http_check"] = http_checker.check_http_security(target_url)
            
            except Exception as e:
                # ERROR HANDLING: HTTP check failures
                error_msg = str(e).lower()
                
                if "connection refused" in error_msg or "refused to connect" in error_msg:
                    # ERROR TYPE: Connection Refused
                    print(f"{report_generator.Colors.YELLOW}[!] Connection refused by server{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    The web server may not be running or may be blocking connections{report_generator.Colors.ENDC}")
                elif "connection timed out" in error_msg or "read timed out" in error_msg:
                    # ERROR TYPE: HTTP Timeout
                    print(f"{report_generator.Colors.YELLOW}[!] HTTP request timed out{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    Server took too long to respond (possible firewall or slow server){report_generator.Colors.ENDC}")
                elif "ssl" in error_msg or "certificate" in error_msg:
                    # ERROR TYPE: SSL/TLS Issues in HTTP check
                    print(f"{report_generator.Colors.YELLOW}[!] SSL/TLS error during HTTP check{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    Try using http:// instead of https:// or check certificate validity{report_generator.Colors.ENDC}")
                elif "name or service not known" in error_msg:
                    # ERROR TYPE: DNS Resolution (in HTTP context)
                    print(f"{report_generator.Colors.YELLOW}[!] Could not resolve hostname for HTTP check{report_generator.Colors.ENDC}")
                else:
                    # ERROR TYPE: Other HTTP errors
                    print(f"{report_generator.Colors.YELLOW}[!] HTTP security check encountered an error{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    {error_msg}{report_generator.Colors.ENDC}")
                
                scan_results["http_check"] = {"error": str(e), "findings": []}
        
        if args.ssl_check or args.all:
            print(f"\n{report_generator.Colors.BOLD}[ SSL/TLS CERTIFICATE CHECK ]{report_generator.Colors.ENDC}")
            print(f"{'-'*70}")
            
            try:
                scan_results["ssl_check"] = ssl_checker.check_ssl_certificate(target_host)
            
            except Exception as e:
                # ERROR HANDLING: SSL check failures
                # Common causes: No SSL/TLS service, certificate errors, connection issues
                error_msg = str(e).lower()
                
                if "connection refused" in error_msg:
                    # ERROR TYPE: No SSL service on this host
                    print(f"{report_generator.Colors.YELLOW}[!] No SSL/TLS service found{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    Port 443 is not accepting connections (HTTPS may not be enabled){report_generator.Colors.ENDC}")
                elif "certificate verify failed" in error_msg:
                    # ERROR TYPE: Certificate verification failure
                    # This is actually already handled in ssl_checker, but catch it here too
                    print(f"{report_generator.Colors.YELLOW}[!] SSL certificate verification failed{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    Certificate may be self-signed or expired{report_generator.Colors.ENDC}")
                elif "timed out" in error_msg:
                    # ERROR TYPE: SSL Timeout
                    print(f"{report_generator.Colors.YELLOW}[!] SSL connection timed out{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    Server did not respond to SSL handshake{report_generator.Colors.ENDC}")
                elif "name or service not known" in error_msg:
                    # ERROR TYPE: DNS Resolution (in SSL context)
                    print(f"{report_generator.Colors.YELLOW}[!] Could not resolve hostname for SSL check{report_generator.Colors.ENDC}")
                else:
                    # ERROR TYPE: Other SSL errors
                    print(f"{report_generator.Colors.YELLOW}[!] SSL/TLS check encountered an error{report_generator.Colors.ENDC}")
                    print(f"{report_generator.Colors.YELLOW}    {error_msg}{report_generator.Colors.ENDC}")
                
                scan_results["ssl_check"] = {"error": str(e), "findings": []}
        
        scan_end_time = datetime.now()
        
        # Calculate total duration
        scan_duration = (scan_end_time - scan_start_time).total_seconds()
        
        # GENERATE REPORT
        print(f"\n{'='*70}")
        print(f"{report_generator.Colors.BOLD}REPORT GENERATION{report_generator.Colors.ENDC}")
        print(f"{report_generator.Colors.CYAN}Ended:    {scan_end_time.strftime('%Y-%m-%d %H:%M:%S')}{report_generator.Colors.ENDC}")
        print(f"{report_generator.Colors.CYAN}Duration: {scan_duration:.2f} seconds{report_generator.Colors.ENDC}")
        print(f"{'='*70}")
        
        timing_info = {
            'start_time': scan_start_time.strftime('%Y-%m-%d %H:%M:%S'),
            'end_time': scan_end_time.strftime('%Y-%m-%d %H:%M:%S'),
            'duration_seconds': round(scan_duration, 2)
        }
        
        # Generate report in requested format
        if args.format == 'json':
            report = report_generator.generate_json_report(scan_results, target_host, timing_info)
        else:
            report = report_generator.generate_text_report(scan_results, target_host, timing_info)
        
        print("\n" + report)
        
        # Save to file
        if args.output:
            report_generator.save_report(report, args.output)
            print(f"\n{report_generator.Colors.GREEN}[+] Scan complete! Report saved to {args.output}{report_generator.Colors.ENDC}")
        else:
            print(f"\n{report_generator.Colors.GREEN}[+] Scan complete!{report_generator.Colors.ENDC}")
            print(f"{report_generator.Colors.CYAN}Tip: Use -o filename to save the report{report_generator.Colors.ENDC}")
    
    except KeyboardInterrupt:
        # Handle Ctrl+C gracefully during scans
        print(f"\n\n{report_generator.Colors.YELLOW}[!] Scan interrupted by user{report_generator.Colors.ENDC}")
        sys.exit(EXIT_SUCCESS) 
    
    except Exception as e:
        print(f"\n{report_generator.Colors.RED}[!] Unexpected error: {e}{report_generator.Colors.ENDC}")
        print(f"{report_generator.Colors.YELLOW}This might be a bug. Please check your input and try again.{report_generator.Colors.ENDC}")
        sys.exit(EXIT_RUNTIME_ERROR)

if __name__ == "__main__":
    main()
