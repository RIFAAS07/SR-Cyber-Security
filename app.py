# pyrefly: ignore [missing-import]
from flask import Flask, render_template, request, jsonify
import socket
import concurrent.futures
# pyrefly: ignore [missing-import]
import whois
# pyrefly: ignore [missing-import]
import dns.resolver
import requests
# pyrefly: ignore [missing-import]
import webview
import sqlite3
from datetime import datetime
import os

app = Flask(__name__)
DB_NAME = 'scans.db'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            status TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

def log_scan(target, scan_type, status):
    try:
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute('INSERT INTO scan_history (target, scan_type, status) VALUES (?, ?, ?)', 
                  (target, scan_type, status))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"DB Error: {e}")

init_db()

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP Proxy"
}

def scan_port(target_ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((target_ip, port))
        sock.close()
        if result == 0:
            return {"port": port, "service": COMMON_PORTS.get(port, "Unknown")}
    except Exception:
        pass
    return None

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    data = request.get_json()
    target = data.get('target')
    
    if not target:
        return jsonify({"error": "Please enter a valid IP address or domain."}), 400

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        return jsonify({"error": "Could not resolve hostname."}), 400

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        future_to_port = {executor.submit(scan_port, target_ip, port): port for port in COMMON_PORTS.keys()}
        for future in concurrent.futures.as_completed(future_to_port):
            res = future.result()
            if res:
                open_ports.append(res)
                
    open_ports = sorted(open_ports, key=lambda k: k['port'])
    log_scan(target, 'Port Scan', 'Success')
    return jsonify({"target_ip": target_ip, "open_ports": open_ports})

@app.route('/whois', methods=['POST'])
def whois_lookup():
    data = request.get_json()
    target = data.get('target')
    if not target:
        return jsonify({"error": "Domain required."}), 400
    try:
        w = whois.whois(target)
        result = {
            "domain_name": w.domain_name,
            "registrar": w.registrar,
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "name_servers": w.name_servers
        }
        log_scan(target, 'WHOIS Lookup', 'Success')
        return jsonify(result)
    except Exception as e:
        log_scan(target, 'WHOIS Lookup', 'Failed')
        return jsonify({"error": f"WHOIS lookup failed: {str(e)}"}), 500

@app.route('/dns', methods=['POST'])
def dns_scan():
    data = request.get_json()
    target = data.get('target')
    if not target:
        return jsonify({"error": "Domain required."}), 400
    
    records = {}
    record_types = ['A', 'MX', 'NS', 'TXT']
    for qtype in record_types:
        try:
            answers = dns.resolver.resolve(target, qtype)
            records[qtype] = [str(rdata) for rdata in answers]
        except Exception:
            records[qtype] = []
            
    log_scan(target, 'DNS Recon', 'Success')
    return jsonify(records)

@app.route('/headers', methods=['POST'])
def header_scan():
    data = request.get_json()
    target = data.get('target')
    if not target:
        return jsonify({"error": "Target required."}), 400
    
    if not target.startswith('http'):
        target = 'https://' + target
        
    try:
        response = requests.get(target, timeout=5)
        headers = dict(response.headers)
        
        # Security Analysis
        security_headers = {
            "Strict-Transport-Security": "Missing",
            "Content-Security-Policy": "Missing",
            "X-Frame-Options": "Missing",
            "X-XSS-Protection": "Missing"
        }
        
        for k in security_headers.keys():
            if k in headers:
                security_headers[k] = "Present"
                
        log_scan(target, 'Header Analyzer', 'Success')
        return jsonify({
            "url": response.url,
            "server": headers.get("Server", "Unknown"),
            "raw_headers": headers,
            "security_analysis": security_headers
        })
    except Exception as e:
        log_scan(target, 'Header Analyzer', 'Failed')
        return jsonify({"error": f"Failed to fetch headers: {str(e)}"}), 500

@app.route('/api/history', methods=['GET'])
def get_history():
    try:
        conn = sqlite3.connect(DB_NAME)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute('SELECT * FROM scan_history ORDER BY timestamp DESC LIMIT 50')
        rows = c.fetchall()
        conn.close()
        return jsonify([dict(ix) for ix in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/directory-scan', methods=['POST'])
def directory_scan():
    data = request.get_json()
    target = data.get('target')
    if not target: return jsonify({"error": "Target required."}), 400
    if not target.startswith('http'): target = 'https://' + target
        
    common_paths = ['/admin', '/login', '/wp-admin', '/config.php', '/robots.txt', '/sitemap.xml', '/.env', '/.git', '/test', '/api']
    found = []
    
    def check_path(p):
        try:
            url = target.rstrip('/') + p
            res = requests.get(url, timeout=3, allow_redirects=False)
            if res.status_code in [200, 301, 302, 401, 403]:
                return {"path": p, "status": res.status_code, "url": url}
        except:
            pass
        return None
        
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        for res in executor.map(check_path, common_paths):
            if res: found.append(res)
                
    log_scan(target, 'Directory Scanner', 'Success')
    return jsonify({"found": found})

@app.route('/subdomains', methods=['POST'])
def subdomains_scan():
    data = request.get_json()
    target = data.get('target')
    if not target: return jsonify({"error": "Target required."}), 400
    
    target = target.replace('http://', '').replace('https://', '').split('/')[0]
    
    try:
        url = f"https://crt.sh/?q=%.{target}&output=json"
        res = requests.get(url, timeout=10)
        subs = set()
        if res.status_code == 200:
            for item in res.json():
                subs.add(item['name_value'])
        
        log_scan(target, 'Subdomain Finder', 'Success')
        return jsonify({"subdomains": list(subs)[:50]})
    except Exception as e:
        log_scan(target, 'Subdomain Finder', 'Failed')
        return jsonify({"error": f"Failed to fetch subdomains: {str(e)}"}), 500

if __name__ == '__main__':
    # Launch as a Desktop Application instead of a web server link
    window = webview.create_window(
        'SR Cyber Security App', 
        app, 
        width=1200, 
        height=800, 
        min_size=(1000, 700)
    )
    webview.start()
