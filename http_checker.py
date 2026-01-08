"""
HTTP Security Checker Module
This module analyzes HTTP/HTTPS websites for common security misconfigurations.
It checks for missing security headers, insecure cookies, and server information leaks.
"""

import requests
from urllib.parse import urlparse

# Disable SSL warnings for testing purposes
# In production, you should NEVER disable SSL verification!
requests.packages.urllib3.disable_warnings()


# Security headers that every modern website should have
SECURITY_HEADERS = {
    "X-Frame-Options": {
        "description": "Prevents clickjacking attacks by controlling if site can be embedded in frames",
        "good_values": ["DENY", "SAMEORIGIN"],
        "severity": "Medium"
    },
    "X-Content-Type-Options": {
        "description": "Prevents MIME-sniffing attacks by forcing declared content types",
        "good_values": ["nosniff"],
        "severity": "Medium"
    },
    "X-XSS-Protection": {
        "description": "Enables browser's built-in XSS (Cross-Site Scripting) filter",
        "good_values": ["1; mode=block"],
        "severity": "Low"
    },
    "Strict-Transport-Security": {
        "description": "Forces browsers to only use HTTPS connections (HSTS)",
        "good_values": None,  # Any value is good, just needs to be present
        "severity": "High"
    },
    "Content-Security-Policy": {
        "description": "Controls what resources browser can load, prevents XSS and injection attacks",
        "good_values": None,  # Complex policies, just check if present
        "severity": "High"
    },
    "Referrer-Policy": {
        "description": "Controls how much referrer information is shared",
        "good_values": ["no-referrer", "strict-origin", "strict-origin-when-cross-origin"],
        "severity": "Low"
    },
    "Permissions-Policy": {
        "description": "Controls which browser features and APIs can be used",
        "good_values": None,
        "severity": "Medium"
    }
}


def check_http_security(target):
    """
    Performs comprehensive HTTP security analysis on a target URL.
    
    What we check:
    1. Security headers - Are critical security headers present?
    2. Server information - Is the server leaking version info?
    3. Cookie security - Are cookies properly secured?
    4. HTTP methods - Are dangerous methods enabled?
    
    Args:
        target (str): URL to check (e.g., "example.com" or "https://example.com")
    
    Returns:
        dict: Dictionary containing all findings and security issues
    """
    # Ensure URL has a scheme (http:// or https://)
    if not target.startswith(('http://', 'https://')):
        target = f"https://{target}"
    
    print(f"\n[*] Starting HTTP security check on {target}")
    
    results = {
        "target": target,
        "security_headers": {},
        "missing_headers": [],
        "cookies": [],
        "server_info": None,
        "allowed_methods": [],
        "findings": []
    }
    
    try:
        # Send a GET request to the target
        print("[*] Sending HTTP request...")
        response = requests.get(target, timeout=10, verify=False, allow_redirects=True)
        
        print(f"[+] Received response: HTTP {response.status_code}\n")
        
        # CHECK SECURITY HEADERS
        print("[*] Analyzing security headers...")
        for header_name, header_info in SECURITY_HEADERS.items():
            if header_name in response.headers:
                header_value = response.headers[header_name]
                results["security_headers"][header_name] = header_value
                print(f"[+] {header_name}: {header_value}")
            else:
                results["missing_headers"].append(header_name)
                finding = {
                    "type": "Missing Security Header",
                    "severity": header_info["severity"],
                    "header": header_name,
                    "description": header_info["description"],
                    "recommendation": f"Add {header_name} header to prevent {header_info['description']}"
                }
                results["findings"].append(finding)
                print(f"[-] MISSING: {header_name} (Severity: {header_info['severity']})")
        
        # CHECK SERVER INFORMATION LEAKAGE
        print("\n[*] Checking for server information leakage...")
        if "Server" in response.headers:
            server_info = response.headers["Server"]
            results["server_info"] = server_info
            print(f"[!] Server header reveals: {server_info}")
            
            if any(char.isdigit() for char in server_info):
                finding = {
                    "type": "Information Disclosure",
                    "severity": "Low",
                    "detail": f"Server header reveals version: {server_info}",
                    "description": "Version information helps attackers identify specific vulnerabilities",
                    "recommendation": "Configure server to hide version information"
                }
                results["findings"].append(finding)
        else:
            print("[+] Server header not present (good - less info disclosure)")
        
        # CHECK POWERED-BY HEADER
        if "X-Powered-By" in response.headers:
            powered_by = response.headers["X-Powered-By"]
            print(f"[!] X-Powered-By header reveals: {powered_by}")
            finding = {
                "type": "Information Disclosure",
                "severity": "Low",
                "detail": f"X-Powered-By header reveals: {powered_by}",
                "description": "Technology stack information can help attackers",
                "recommendation": "Remove X-Powered-By header"
            }
            results["findings"].append(finding)
        
        # CHECK COOKIE SECURITY
        print("\n[*] Analyzing cookies...")
        if response.cookies:
            for cookie in response.cookies:
                cookie_info = {
                    "name": cookie.name,
                    "secure": cookie.secure,      # Should be True for HTTPS-only
                    "httponly": cookie.has_nonstandard_attr('HttpOnly'),  # Prevents JavaScript access
                    "samesite": cookie.get_nonstandard_attr('SameSite', None)  # CSRF protection
                }
                results["cookies"].append(cookie_info)
                
                print(f"\n  Cookie: {cookie.name}")
                
                # Check if cookie lacks Secure flag (sent over unencrypted HTTP)
                if not cookie.secure:
                    print(f"    [!] Missing 'Secure' flag - can be sent over HTTP!")
                    finding = {
                        "type": "Insecure Cookie",
                        "severity": "Medium",
                        "cookie": cookie.name,
                        "detail": "Cookie lacks 'Secure' flag",
                        "description": "Cookie can be transmitted over unencrypted connections",
                        "recommendation": f"Set 'Secure' flag on cookie '{cookie.name}'"
                    }
                    results["findings"].append(finding)
                
                # Check if cookie lacks HttpOnly flag (accessible via JavaScript)
                if not cookie_info["httponly"]:
                    print(f"    [!] Missing 'HttpOnly' flag - accessible via JavaScript!")
                    finding = {
                        "type": "Insecure Cookie",
                        "severity": "Medium",
                        "cookie": cookie.name,
                        "detail": "Cookie lacks 'HttpOnly' flag",
                        "description": "Cookie can be stolen via XSS attacks",
                        "recommendation": f"Set 'HttpOnly' flag on cookie '{cookie.name}'"
                    }
                    results["findings"].append(finding)
                
                # Check SameSite attribute (CSRF protection)
                if not cookie_info["samesite"]:
                    print(f"    [!] Missing 'SameSite' attribute!")
                    finding = {
                        "type": "Insecure Cookie",
                        "severity": "Low",
                        "cookie": cookie.name,
                        "detail": "Cookie lacks 'SameSite' attribute",
                        "description": "Cookie may be vulnerable to CSRF attacks",
                        "recommendation": f"Set 'SameSite' attribute on cookie '{cookie.name}'"
                    }
                    results["findings"].append(finding)
        else:
            print("[*] No cookies found in response")
        
        # CHECK HTTP METHODS
        print("\n[*] Checking allowed HTTP methods...")
        try:
            # OPTIONS request reveals which HTTP methods are allowed
            options_response = requests.options(target, timeout=5, verify=False)
            
            if "Allow" in options_response.headers:
                allowed_methods = options_response.headers["Allow"].split(", ")
                results["allowed_methods"] = allowed_methods
                print(f"[*] Allowed methods: {', '.join(allowed_methods)}")
                
                # PUT and DELETE methods can be dangerous
                dangerous_methods = ["PUT", "DELETE", "TRACE", "CONNECT"]
                found_dangerous = [m for m in dangerous_methods if m in allowed_methods]
                
                if found_dangerous:
                    print(f"[!] Potentially dangerous methods enabled: {', '.join(found_dangerous)}")
                    finding = {
                        "type": "Dangerous HTTP Methods",
                        "severity": "Medium",
                        "methods": found_dangerous,
                        "description": "Dangerous HTTP methods may allow unauthorized modifications",
                        "recommendation": "Disable unnecessary HTTP methods (PUT, DELETE, TRACE)"
                    }
                    results["findings"].append(finding)
        except:
            print("[*] Could not determine allowed methods (OPTIONS not supported)")
        
        # SUMMARY
        print(f"\n[*] Analysis complete!")
        print(f"[*] Total findings: {len(results['findings'])}")
        
        return results
        
    except requests.exceptions.SSLError as e:
        print(f"[!] SSL Error: {e}")
        return {"error": "SSL verification failed", "target": target}
    except requests.exceptions.ConnectionError:
        print(f"[!] Connection Error: Could not connect to {target}")
        return {"error": "Connection failed", "target": target}
    except requests.exceptions.Timeout:
        print(f"[!] Timeout: {target} took too long to respond")
        return {"error": "Request timeout", "target": target}
    except Exception as e:
        print(f"[!] Unexpected error: {e}")
        return {"error": str(e), "target": target}

if __name__ == "__main__":
    # Test on example.com
    results = check_http_security("example.com")
    
    if "error" not in results:
        print("\n" + "="*60)
        print("SECURITY ANALYSIS SUMMARY")
        print("="*60)
        print(f"\nTarget: {results['target']}")
        print(f"Total Security Issues Found: {len(results['findings'])}")
        
        if results['findings']:
            print("\nFindings:")
            for i, finding in enumerate(results['findings'], 1):
                print(f"\n{i}. {finding['type']} (Severity: {finding['severity']})")
                print(f"   {finding['description']}")
                print(f"   Recommendation: {finding['recommendation']}")
