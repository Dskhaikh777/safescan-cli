"""
SSL/TLS Certificate Checker Module
This module verifies SSL/TLS certificates and checks for common SSL-related issues.
SSL/TLS is what makes HTTPS secure - it encrypts data between you and websites.
"""

import socket
import ssl
from datetime import datetime


def check_ssl_certificate(target, port=443):
    print(f"\n[*] Checking SSL/TLS certificate for {target}:{port}")
    
    results = {
        "target": target,
        "port": port,
        "certificate": {},
        "findings": []
    }
    
    try:
        context = ssl.create_default_context()
        
        # Create a socket connection
        print("[*] Establishing connection...")
        with socket.create_connection((target, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=target) as ssock:
                # Get certificate information
                cert = ssock.getpeercert()
                
                # Get SSL/TLS version being used
                ssl_version = ssock.version()
                results["ssl_version"] = ssl_version
                print(f"[+] SSL/TLS Version: {ssl_version}")
                
                # Check for outdated SSL/TLS versions
                if ssl_version in ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]:
                    finding = {
                        "type": "Outdated SSL/TLS Protocol",
                        "severity": "High",
                        "detail": f"Using {ssl_version}",
                        "description": "Old SSL/TLS versions have known vulnerabilities",
                        "recommendation": "Upgrade to TLS 1.2 or TLS 1.3"
                    }
                    results["findings"].append(finding)
                    print(f"[!] WARNING: {ssl_version} is outdated and insecure!")
                else:
                    print(f"[+] Using secure protocol: {ssl_version}")
                
                # EXTRACT CERTIFICATE DETAILS               
                subject = dict(x[0] for x in cert['subject'])
                common_name = subject.get('commonName', 'Unknown')
                results["certificate"]["common_name"] = common_name
                print(f"[*] Certificate Common Name: {common_name}")
                
                # Check if common name matches our target
                if common_name.startswith('*.'):
                    # Wildcard certificate
                    domain_part = common_name[2:]  # Remove *.
                    if not target.endswith(domain_part):
                        finding = {
                            "type": "Certificate Name Mismatch",
                            "severity": "High",
                            "detail": f"Certificate CN '{common_name}' doesn't match '{target}'",
                            "description": "Certificate is not valid for this domain",
                            "recommendation": "Ensure certificate matches the domain name"
                        }
                        results["findings"].append(finding)
                        print(f"[!] WARNING: Certificate name mismatch!")
                elif common_name != target:
                    # Not a wildcard, direct comparison
                    finding = {
                        "type": "Certificate Name Mismatch",
                        "severity": "Medium",
                        "detail": f"Certificate CN '{common_name}' doesn't match '{target}'",
                        "description": "Certificate common name doesn't exactly match hostname",
                        "recommendation": "Verify this is expected (could be multi-domain cert)"
                    }
                    results["findings"].append(finding)
                    print(f"[!] Note: Certificate CN doesn't exactly match target")
                
                # Issuer - who signed/created the certificate
                issuer = dict(x[0] for x in cert['issuer'])
                issuer_name = issuer.get('organizationName', 'Unknown')
                results["certificate"]["issuer"] = issuer_name
                print(f"[*] Certificate Issuer: {issuer_name}")
                
                # Check if self-signed (issuer = subject)
                if subject == issuer:
                    finding = {
                        "type": "Self-Signed Certificate",
                        "severity": "Medium",
                        "detail": "Certificate is self-signed",
                        "description": "Self-signed certificates are not trusted by browsers",
                        "recommendation": "Use a certificate from a trusted CA for production"
                    }
                    results["findings"].append(finding)
                    print("[!] Certificate is self-signed (not trusted by default)")
                
                not_before = cert['notBefore']
                not_before_date = datetime.strptime(not_before, '%b %d %H:%M:%S %Y %Z')
                results["certificate"]["valid_from"] = not_before_date.isoformat()
                
                # notAfter - when certificate expires
                not_after = cert['notAfter']
                not_after_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                results["certificate"]["valid_until"] = not_after_date.isoformat()
                
                print(f"[*] Valid From: {not_before_date.strftime('%Y-%m-%d')}")
                print(f"[*] Valid Until: {not_after_date.strftime('%Y-%m-%d')}")
                
                # Calculate days until expiration
                now = datetime.now()
                days_until_expiry = (not_after_date - now).days
                results["certificate"]["days_until_expiry"] = days_until_expiry
                
                if days_until_expiry < 0:
                    finding = {
                        "type": "Expired Certificate",
                        "severity": "High",
                        "detail": f"Certificate expired {abs(days_until_expiry)} days ago",
                        "description": "Expired certificates cause browser warnings and security issues",
                        "recommendation": "Renew certificate immediately"
                    }
                    results["findings"].append(finding)
                    print(f"[!] CRITICAL: Certificate EXPIRED {abs(days_until_expiry)} days ago!")
                elif days_until_expiry < 30:
                    finding = {
                        "type": "Certificate Expiring Soon",
                        "severity": "Medium",
                        "detail": f"Certificate expires in {days_until_expiry} days",
                        "description": "Certificate is close to expiration",
                        "recommendation": "Renew certificate soon to avoid service disruption"
                    }
                    results["findings"].append(finding)
                    print(f"[!] WARNING: Certificate expires in {days_until_expiry} days!")
                else:
                    print(f"[+] Certificate valid for {days_until_expiry} more days")
                
                if 'subjectAltName' in cert:
                    san_list = [x[1] for x in cert['subjectAltName']]
                    results["certificate"]["subject_alt_names"] = san_list
                    print(f"[*] Subject Alternative Names: {', '.join(san_list[:5])}")
                    if len(san_list) > 5:
                        print(f"    ... and {len(san_list) - 5} more")
                
                # CIPHER SUITE
                cipher = ssock.cipher()
                if cipher:
                    cipher_name, tls_version, bits = cipher
                    results["cipher"] = {
                        "name": cipher_name,
                        "version": tls_version,
                        "bits": bits
                    }
                    print(f"[*] Cipher Suite: {cipher_name} ({bits} bits)")
                    
                    # Check for weak ciphers (< 128 bits)
                    if bits < 128:
                        finding = {
                            "type": "Weak Cipher",
                            "severity": "High",
                            "detail": f"Cipher uses only {bits} bits",
                            "description": "Weak encryption can be broken by attackers",
                            "recommendation": "Upgrade to minimum 128-bit encryption"
                        }
                        results["findings"].append(finding)
                        print(f"[!] WARNING: Weak cipher strength ({bits} bits)!")
                
                print(f"\n[*] SSL/TLS check complete!")
                print(f"[*] Total findings: {len(results['findings'])}")
                
                return results
                
    except ssl.SSLError as e:
        print(f"[!] SSL Error: {e}")
        # Common SSL errors and what they mean
        error_msg = str(e)
        if "certificate verify failed" in error_msg:
            finding = {
                "type": "Certificate Verification Failed",
                "severity": "High",
                "detail": str(e),
                "description": "Certificate chain could not be verified",
                "recommendation": "Check if certificate is properly signed by trusted CA"
            }
        else:
            finding = {
                "type": "SSL Connection Error",
                "severity": "High",
                "detail": str(e),
                "description": "Failed to establish secure connection",
                "recommendation": "Verify SSL/TLS configuration"
            }
        results["findings"].append(finding)
        results["error"] = str(e)
        return results
        
    except socket.gaierror:
        print(f"[!] Error: Could not resolve hostname {target}")
        return {"error": "Could not resolve hostname", "target": target}
        
    except socket.timeout:
        print(f"[!] Error: Connection to {target}:{port} timed out")
        return {"error": "Connection timeout", "target": target}
        
    except Exception as e:
        print(f"[!] Unexpected error: {e}")
        return {"error": str(e), "target": target}

if __name__ == "__main__":
    # Test on a well-known secure site
    results = check_ssl_certificate("google.com")
    
    if "error" not in results:
        print("\n" + "="*60)
        print("SSL/TLS CERTIFICATE ANALYSIS")
        print("="*60)
        print(f"\nTarget: {results['target']}")
        print(f"SSL Version: {results.get('ssl_version', 'Unknown')}")
        
        cert = results.get('certificate', {})
        print(f"\nCertificate Details:")
        print(f"  Common Name: {cert.get('common_name', 'Unknown')}")
        print(f"  Issuer: {cert.get('issuer', 'Unknown')}")
        print(f"  Valid Until: {cert.get('valid_until', 'Unknown')}")
        print(f"  Days Until Expiry: {cert.get('days_until_expiry', 'Unknown')}")
        
        if results['findings']:
            print(f"\nSecurity Findings: {len(results['findings'])}")
            for i, finding in enumerate(results['findings'], 1):
                print(f"\n{i}. {finding['type']} (Severity: {finding['severity']})")
                print(f"   {finding['description']}")
        else:
            print("\n[+] No security issues found!")
