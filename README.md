# SafeScan-CLI

A beginner-friendly, CLI-based vulnerability scanner built for educational purposes. This tool helps cybersecurity students and interns learn about basic security assessment techniques.

## 🎥 Demo

![SafeScan-CLI Demo](assets/SafeScan_DEMO.gif)

> The demo shows port scanning, HTTP security analysis, SSL/TLS checks, and report generation on authorized test targets.

## ⚠️ Disclaimer

**IMPORTANT:** This tool is for **EDUCATIONAL PURPOSES ONLY**. 

- Only scan systems you **own** or have **explicit written permission** to test
- Unauthorized scanning is **illegal** and unethical
- Always follow responsible disclosure practices
- This is a basic learning tool, not a replacement for professional security tools

## 🎯 Features

This scanner performs the following security checks:

### 1. **Port Scanning**
- Scans common ports (21, 22, 23, 25, 80, 443, 3306, 3389, 8080, 8443)
- Identifies open ports and running services
- Attempts banner grabbing for service version detection
- Flags potentially dangerous services (Telnet, FTP, MySQL, RDP, SMB)

### 2. **HTTP Security Analysis**
- Checks for missing security headers:
  - `X-Frame-Options` (Clickjacking protection)
  - `X-XSS-Protection` (XSS filter)
  - `Strict-Transport-Security` (HSTS)
  - `Content-Security-Policy` (Resource control)
  - `X-Content-Type-Options` (MIME-sniffing protection)
  - And more...
- Analyzes cookie security (Secure, HttpOnly, SameSite flags)
- Detects server information leakage
- Checks for dangerous HTTP methods (PUT, DELETE, TRACE)

### 3. **SSL/TLS Certificate Verification**
- Verifies certificate validity and expiration
- Checks certificate issuer
- Detects self-signed certificates
- Validates SSL/TLS protocol version
- Analyzes cipher strength
- Checks for certificate name mismatches

### 4. **Report Generation**
- Color-coded terminal output for easy reading
- JSON export for programmatic processing
- Severity-based finding categorization (Critical, High, Medium, Low, Info)
- Detailed recommendations for each finding

## 📋 Requirements

- Python 3.6 or higher
- `requests` library (only external dependency)

## 🚀 Installation

1. **Clone or download this repository:**
   ```bash
   cd c:\Users\Dskhaikh777\Desktop\Projects\Vuln_Scanner
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

That's it! The scanner only uses one external library (`requests`) and relies on Python's standard library for everything else.

## 💻 Usage

### Basic Usage

Run all scans on a target:
```bash
python scanner.py --target example.com --all
```

### Specific Scan Types

**Port scan only:**
```bash
python scanner.py --target example.com --port-scan
```

**HTTP security check only:**
```bash
python scanner.py --target example.com --http-check
```

**SSL/TLS check only:**
```bash
python scanner.py --target example.com --ssl-check
```

**Combine multiple scans:**
```bash
python scanner.py --target example.com --port-scan --ssl-check
```

### Output Options

**Save report to file (text format):**
```bash
python scanner.py --target example.com --all --output report.txt
```

**Save report as JSON:**
```bash
python scanner.py --target example.com --all --format json --output report.json
```

### Command-Line Arguments

```
Required:
  -t, --target TARGET     Target hostname or IP address

Scan Options:
  -p, --port-scan        Perform port scanning
  -w, --http-check       Check HTTP security headers
  -s, --ssl-check        Verify SSL/TLS certificate
  -a, --all              Run all available scans

Output Options:
  -o, --output FILE      Save report to file
  -f, --format FORMAT    Report format: text (default) or json
```

## 📄 License

This project is released for educational purposes. Use responsibly and ethically.

---

**Remember:** With great power comes great responsibility. Happy (ethical) hacking! 🔐
