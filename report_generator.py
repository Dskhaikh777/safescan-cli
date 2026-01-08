import json
from datetime import datetime

class Colors:

    HEADER = '\033[95m'      # Magenta/Pink
    BLUE = '\033[94m'        # Blue
    CYAN = '\033[96m'        # Cyan
    GREEN = '\033[92m'       # Green
    YELLOW = '\033[93m'      # Yellow
    RED = '\033[91m'         # Red
    ENDC = '\033[0m'         # Reset to default
    BOLD = '\033[1m'         # Bold text
    UNDERLINE = '\033[4m'    # Underlined text


def get_severity_color(severity):
    
    severity_colors = {
        "High": Colors.RED + Colors.BOLD,
        "Medium": Colors.YELLOW,
        "Low": Colors.CYAN,
        "Info": Colors.BLUE
    }
    return severity_colors.get(severity, Colors.ENDC)


def generate_text_report(scan_results, target, timing_info=None):
    
    report_lines = []
    
    # REPORT HEADER
    report_lines.append(Colors.BOLD + Colors.HEADER + "="*70 + Colors.ENDC)
    report_lines.append(Colors.BOLD + Colors.HEADER + 
                       "         VULNERABILITY SCAN REPORT" + Colors.ENDC)
    report_lines.append(Colors.BOLD + Colors.HEADER + "="*70 + Colors.ENDC)
    report_lines.append("")
    
    # Scan metadata
    report_lines.append(f"{Colors.BOLD}Target:{Colors.ENDC} {target}")
    
    # Display timing information
    if timing_info:
        report_lines.append(f"{Colors.BOLD}Scan Start:{Colors.ENDC} {timing_info['start_time']}")
        report_lines.append(f"{Colors.BOLD}Scan End:{Colors.ENDC} {timing_info['end_time']}")
        report_lines.append(f"{Colors.BOLD}Duration:{Colors.ENDC} {timing_info['duration_seconds']} seconds")
    else:
        report_lines.append(f"{Colors.BOLD}Scan Date:{Colors.ENDC} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    report_lines.append("")
    
    # RISK SUMMARY
    report_lines.append(Colors.BOLD + Colors.HEADER + "="*70 + Colors.ENDC)
    report_lines.append(Colors.BOLD + Colors.HEADER + "                          RISK SUMMARY" + Colors.ENDC)
    report_lines.append(Colors.BOLD + Colors.HEADER + "="*70 + Colors.ENDC)
    report_lines.append("")
    
    # Count findings by severity
    all_findings = []
    
    # Collect all findings from different scan types
    if "port_scan" in scan_results and scan_results["port_scan"]:
        all_findings.extend(scan_results["port_scan"].get("findings", []))
    
    if "http_check" in scan_results and scan_results["http_check"]:
        all_findings.extend(scan_results["http_check"].get("findings", []))
    
    if "ssl_check" in scan_results and scan_results["ssl_check"]:
        all_findings.extend(scan_results["ssl_check"].get("findings", []))
    
    # Count by severity using standardized model
    severity_count = {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Info": 0
    }
    
    for finding in all_findings:
        severity = finding.get("severity", "Info")
        severity_count[severity] = severity_count.get(severity, 0) + 1
    
    #OVERALL RISK LEVEL
    if severity_count["High"] > 0:
        risk_level = "HIGH RISK"
        risk_color = Colors.RED + Colors.BOLD
        risk_icon = "🔴"
    elif severity_count["Medium"] > 0:
        risk_level = "MODERATE RISK"
        risk_color = Colors.YELLOW + Colors.BOLD
        risk_icon = "⚠️"
    elif severity_count["Low"] > 0:
        risk_level = "LOW RISK"
        risk_color = Colors.CYAN + Colors.BOLD
        risk_icon = "🟡"
    else:
        risk_level = "MINIMAL RISK"
        risk_color = Colors.GREEN + Colors.BOLD
        risk_icon = "✅"
    
    # Display overall risk prominently
    report_lines.append(f"{risk_color}Overall Risk Level: {risk_level} {risk_icon}{Colors.ENDC}")
    report_lines.append("")
    
    # Display total findings with emphasis
    total_findings = len(all_findings)
    if total_findings == 0:
        report_lines.append(f"{Colors.GREEN}{Colors.BOLD}✓ No security findings detected!{Colors.ENDC}")
    else:
        report_lines.append(f"{Colors.BOLD}Total Security Findings: {Colors.RED if total_findings > 5 else Colors.YELLOW}{total_findings}{Colors.ENDC}")
    
    report_lines.append("")
    
    # Display detailed breakdown by severity
    report_lines.append(f"{Colors.BOLD}Findings by Severity:{Colors.ENDC}")
    report_lines.append("")
    
    for severity in ["High", "Medium", "Low", "Info"]:
        count = severity_count[severity]
        color = get_severity_color(severity)
        
        # Create visual bar for each severity
        if count > 0:
            # Determine severity icon
            if severity == "High":
                icon = "🔴"
            elif severity == "Medium":
                icon = "⚠️"
            elif severity == "Low":
                icon = "🟡"
            else:
                icon = "ℹ️"
            
            # Create visual representation with bars
            bar_length = min(count, 20)  # Cap at 20 for display
            bar = "█" * bar_length
            
            report_lines.append(f"  {color}{icon} {severity:8s} │ {count:3d} │ {bar}{Colors.ENDC}")
        else:
            # Show zero counts in gray
            report_lines.append(f"  {Colors.CYAN}{severity:8s} │   0 │{Colors.ENDC}")
    
    report_lines.append("")
    report_lines.append(Colors.BOLD + Colors.HEADER + "="*70 + Colors.ENDC)

    report_lines.append("")
    
    # PORT SCAN RESULTS
    if "port_scan" in scan_results and scan_results["port_scan"]:
        port_results = scan_results["port_scan"]
        
        report_lines.append(Colors.BOLD + Colors.UNDERLINE + "PORT SCAN RESULTS" + Colors.ENDC)
        report_lines.append("")
        
        if "error" in port_results:
            report_lines.append(f"{Colors.RED}Error: {port_results['error']}{Colors.ENDC}")
        else:
            open_ports = port_results.get("open_ports", [])
            report_lines.append(f"Open Ports Found: {Colors.BOLD}{len(open_ports)}{Colors.ENDC}")
            report_lines.append("")
            
            for port_info in open_ports:
                port_num = port_info["port"]
                service = port_info["service"]
                banner = port_info.get("banner", "No banner")
                
                report_lines.append(f"  {Colors.GREEN}[+]{Colors.ENDC} Port {Colors.BOLD}{port_num}{Colors.ENDC} - {service}")
                if banner and banner != "No banner":
                    banner_display = banner[:80] + "..." if len(banner) > 80 else banner
                    report_lines.append(f"      Banner: {Colors.CYAN}{banner_display}{Colors.ENDC}")
            
            report_lines.append("")
    
    # HTTP SECURITY CHECK RESULTS
    if "http_check" in scan_results and scan_results["http_check"]:
        http_results = scan_results["http_check"]
        
        report_lines.append(Colors.BOLD + Colors.UNDERLINE + "HTTP SECURITY ANALYSIS" + Colors.ENDC)
        report_lines.append("")
        
        if "error" in http_results:
            report_lines.append(f"{Colors.RED}Error: {http_results['error']}{Colors.ENDC}")
        else:
            # Security headers
            missing_headers = http_results.get("missing_headers", [])
            present_headers = http_results.get("security_headers", {})
            
            report_lines.append(f"{Colors.BOLD}Security Headers:{Colors.ENDC}")
            report_lines.append(f"  Present: {len(present_headers)}")
            report_lines.append(f"  Missing: {Colors.YELLOW}{len(missing_headers)}{Colors.ENDC}")
            
            if missing_headers:
                report_lines.append("")
                report_lines.append(f"  {Colors.YELLOW}Missing Security Headers:{Colors.ENDC}")
                for header in missing_headers[:5]:  # Show first 5
                    report_lines.append(f"    - {header}")
            
            # Server information
            server_info = http_results.get("server_info")
            if server_info:
                report_lines.append("")
                report_lines.append(f"{Colors.BOLD}Server Information:{Colors.ENDC}")
                report_lines.append(f"  {server_info}")
            
            # Cookies
            cookies = http_results.get("cookies", [])
            if cookies:
                report_lines.append("")
                report_lines.append(f"{Colors.BOLD}Cookies Analyzed:{Colors.ENDC} {len(cookies)}")
            
            report_lines.append("")
    
    # SSL/TLS CHECK RESULTS
    if "ssl_check" in scan_results and scan_results["ssl_check"]:
        ssl_results = scan_results["ssl_check"]
        
        report_lines.append(Colors.BOLD + Colors.UNDERLINE + "SSL/TLS CERTIFICATE ANALYSIS" + Colors.ENDC)
        report_lines.append("")
        
        if "error" in ssl_results:
            report_lines.append(f"{Colors.RED}Error: {ssl_results['error']}{Colors.ENDC}")
        else:
            ssl_version = ssl_results.get("ssl_version", "Unknown")
            report_lines.append(f"{Colors.BOLD}SSL/TLS Version:{Colors.ENDC} {ssl_version}")
            
            cert = ssl_results.get("certificate", {})
            if cert:
                report_lines.append("")
                report_lines.append(f"{Colors.BOLD}Certificate Details:{Colors.ENDC}")
                report_lines.append(f"  Common Name: {cert.get('common_name', 'Unknown')}")
                report_lines.append(f"  Issuer: {cert.get('issuer', 'Unknown')}")
                report_lines.append(f"  Valid Until: {cert.get('valid_until', 'Unknown')}")
                
                days_left = cert.get('days_until_expiry')
                if days_left is not None:
                    if days_left < 0:
                        color = Colors.RED
                        status = "EXPIRED"
                    elif days_left < 30:
                        color = Colors.YELLOW
                        status = "Expiring Soon"
                    else:
                        color = Colors.GREEN
                        status = "Valid"
                    
                    report_lines.append(f"  Days Until Expiry: {color}{days_left} ({status}){Colors.ENDC}")
            
            cipher = ssl_results.get("cipher", {})
            if cipher:
                report_lines.append("")
                report_lines.append(f"{Colors.BOLD}Cipher Suite:{Colors.ENDC}")
                report_lines.append(f"  {cipher.get('name', 'Unknown')} ({cipher.get('bits', '?')} bits)")
            
            report_lines.append("")
    
    # DETAILED FINDINGS
    if all_findings:
        report_lines.append(Colors.BOLD + Colors.UNDERLINE + "DETAILED FINDINGS" + Colors.ENDC)
        report_lines.append("")
        
        # Sort findings by severity
        severity_order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
        sorted_findings = sorted(all_findings, key=lambda x: severity_order.get(x.get("severity", "Info"), 4))
        
        for i, finding in enumerate(sorted_findings, 1):
            severity = finding.get("severity", "Info")
            finding_type = finding.get("type", "Unknown")
            description = finding.get("description", "")
            recommendation = finding.get("recommendation", "")
            detail = finding.get("detail", "")
            
            color = get_severity_color(severity)
            
            report_lines.append(f"{color}[{severity}]{Colors.ENDC} {Colors.BOLD}{finding_type}{Colors.ENDC}")
            if detail:
                report_lines.append(f"  Detail: {detail}")
            if description:
                report_lines.append(f"  Description: {description}")
            if recommendation:
                report_lines.append(f"  {Colors.BOLD}Recommendation:{Colors.ENDC} {recommendation}")
            report_lines.append("")
    
    # ===== FOOTER =====
    report_lines.append(Colors.BOLD + Colors.HEADER + "="*70 + Colors.ENDC)
    report_lines.append(Colors.BOLD + "         END OF REPORT" + Colors.ENDC)
    report_lines.append(Colors.HEADER + "="*70 + Colors.ENDC)
    report_lines.append("")
    report_lines.append(Colors.CYAN + "NOTE: This is a basic scanner for learning purposes." + Colors.ENDC)
    report_lines.append(Colors.CYAN + "Always use professional tools for production security assessments." + Colors.ENDC)
    
    return "\n".join(report_lines)


def generate_json_report(scan_results, target, timing_info=None):
    
    # BUILD STRUCTURED REPORT
    report = {
        "metadata": {
            "target": target,
            "scan_date": datetime.now().isoformat(),
            "scanner_version": "1.0",
            "scanner_name": "SafeScan-CLI"
        },
        
        "raw_data": {
            "port_scan": {},
            "http_security": {},
            "ssl_certificate": {}
        },
        
        "findings": {
            "all_findings": [],
            "by_module": {
                "port_scan": [],
                "http_security": [],
                "ssl_certificate": []
            }
        },
        
        # SUMMARY
        "summary": {
            "total_findings": 0,
            "by_severity": {
                "High": 0,
                "Medium": 0,
                "Low": 0,
                "Info": 0
            },
            "scans_performed": []
        }
    }
    
    if timing_info:
        report["metadata"]["timing"] = timing_info
    
    # PROCESS PORT SCAN RESULTS
    if "port_scan" in scan_results and scan_results["port_scan"]:
        port_data = scan_results["port_scan"]
    
        if "open_ports" in port_data:
            report["raw_data"]["port_scan"] = {
                "open_ports": port_data["open_ports"],
                "scan_complete": True
            }
            report["summary"]["scans_performed"].append("port_scan")
        
        if "findings" in port_data:
            findings = port_data["findings"]
            report["findings"]["by_module"]["port_scan"] = findings
            report["findings"]["all_findings"].extend(findings)
            
            # Count by severity
            for finding in findings:
                severity = finding.get("severity", "Info")
                report["summary"]["by_severity"][severity] += 1
    
    # PROCESS HTTP SECURITY CHECK RESULTS
    if "http_check" in scan_results and scan_results["http_check"]:
        http_data = scan_results["http_check"]
        
        raw_http = {}
        
        if "security_headers" in http_data:
            raw_http["headers_present"] = http_data["security_headers"]
        
        if "missing_headers" in http_data:
            raw_http["headers_missing"] = http_data["missing_headers"]
        
        if "server_info" in http_data:
            raw_http["server_information"] = http_data["server_info"]
        
        if "cookies" in http_data:
            raw_http["cookies"] = http_data["cookies"]
        
        if "dangerous_methods" in http_data:
            raw_http["http_methods_enabled"] = http_data["dangerous_methods"]
        
        if raw_http:
            report["raw_data"]["http_security"] = raw_http
            report["summary"]["scans_performed"].append("http_security")
        
        if "findings" in http_data:
            findings = http_data["findings"]
            report["findings"]["by_module"]["http_security"] = findings
            report["findings"]["all_findings"].extend(findings)
            
            # Count by severity
            for finding in findings:
                severity = finding.get("severity", "Info")
                report["summary"]["by_severity"][severity] += 1
    
    # PROCESS SSL/TLS CERTIFICATE RESULTS
    if "ssl_check" in scan_results and scan_results["ssl_check"]:
        ssl_data = scan_results["ssl_check"]
        
        raw_ssl = {}
        
        if "ssl_version" in ssl_data:
            raw_ssl["tls_version"] = ssl_data["ssl_version"]
        
        if "certificate" in ssl_data:
            raw_ssl["certificate"] = ssl_data["certificate"]
        
        if "cipher" in ssl_data:
            raw_ssl["cipher_suite"] = ssl_data["cipher"]
        
        if raw_ssl:
            report["raw_data"]["ssl_certificate"] = raw_ssl
            report["summary"]["scans_performed"].append("ssl_certificate")
        
        # FINDINGS: SSL/TLS security issues
        if "findings" in ssl_data:
            findings = ssl_data["findings"]
            report["findings"]["by_module"]["ssl_certificate"] = findings
            report["findings"]["all_findings"].extend(findings)
            
            # Count by severity
            for finding in findings:
                severity = finding.get("severity", "Info")
                report["summary"]["by_severity"][severity] += 1
    
    # FINALIZE SUMMARY
    report["summary"]["total_findings"] = len(report["findings"]["all_findings"])
    
    return json.dumps(report, indent=2, default=str)


def save_report(report_content, filename):
    
    try:
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(report_content)
        print(f"\n{Colors.GREEN}[+] Report saved to: {filename}{Colors.ENDC}")
        return True
    except Exception as e:
        print(f"\n{Colors.RED}[!] Error saving report: {e}{Colors.ENDC}")
        return False


# Example usage if run directly (for testing)
if __name__ == "__main__":
    # Sample scan results for testing
    sample_results = {
        "port_scan": {
            "target": "example.com",
            "open_ports": [
                {"port": 80, "service": "HTTP", "banner": "Apache/2.4.41"},
                {"port": 443, "service": "HTTPS", "banner": "No banner"}
            ],
            "findings": []
        },
        "http_check": {
            "target": "https://example.com",
            "missing_headers": ["Content-Security-Policy", "Strict-Transport-Security"],
            "findings": [
                {
                    "type": "Missing Security Header",
                    "severity": "High",
                    "header": "Content-Security-Policy",
                    "description": "Controls what resources browser can load",
                    "recommendation": "Add Content-Security-Policy header"
                }
            ]
        },
        "ssl_check": {
            "target": "example.com",
            "ssl_version": "TLSv1.3",
            "certificate": {
                "common_name": "example.com",
                "issuer": "DigiCert Inc",
                "days_until_expiry": 180
            },
            "findings": []
        }
    }
    
    # Generate text report
    print("\n=== TEXT REPORT ===\n")
    text_report = generate_text_report(sample_results, "example.com")
    print(text_report)
    
    # Generate JSON report
    print("\n\n=== JSON REPORT ===\n")
    json_report = generate_json_report(sample_results, "example.com")
    print(json_report)
