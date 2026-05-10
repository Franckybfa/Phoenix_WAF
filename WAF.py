"""
WAF Personnalisé — Projet ENSAM Casablanca
Auteur : ENSAM Cybersecurity Project

Architecture :
    Client  →  [ WAF Python :8080 ]  →  DVWA

Objectifs :
- Reverse proxy HTTP
- Inspection GET / POST / HEADERS
- Réduction des faux positifs
- Système de scoring
- Journalisation
- Mode MONITOR / BLOCK
- Détection SQLi / XSS / RCE / LFI / SSRF / XXE
"""

import re
import logging
import urllib.request
import urllib.error

from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

from urllib.parse import (
    urlparse,
    parse_qs,
    unquote
)
import threading
import time
# ============================================================
# CONFIGURATION
# ============================================================

WAF_HOST = "0.0.0.0"
WAF_PORT = 8080

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 42001

MODE = "BLOCK"

BLOCK_THRESHOLD = 10

LOG_FILE = "waf.log"



# ============================================================
# IP TRACKING — Score cumulatif + Banlist (in-memory)
# ============================================================

ip_scores = {}        # { "ip": int }
ip_banlist = set()    # { "ip" }
ip_lock = threading.Lock()

# Seuil de ban cumulatif (somme des scores de toutes les requêtes)
BAN_THRESHOLD = 30

# Durée de mémoire du score en secondes (ex: 300 = 5 minutes)
# Mettre à None pour ne jamais reset
SCORE_TTL = 300       # { "ip": timestamp_derniere_requete }
ip_last_seen = {}

# ============================================================
# HEADERS
# ============================================================

SAFE_HEADERS = {
    "host",
    "accept",
    "accept-language",
    "accept-encoding",
    "connection",
    "cache-control",
    "upgrade-insecure-requests",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-user",
    "sec-fetch-dest",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "priority"
}

INSPECT_HEADERS = {
    "user-agent",
    "cookie",
    "referer",
    "origin",
    "x-forwarded-for"
}

# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)

logger = logging.getLogger("WAF")

# ============================================================
# RULES
# ============================================================

RULES = [

    # ========================================================
    # SQL INJECTION
    # ========================================================

    {
        "name": "SQLi - UNION SELECT",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"union(?:\s|\/\*.*?\*\/|\+)+select",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - Boolean Based",
        "score": 7,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(or|and)\s+('?[\d]+'?\s*=\s*'?[\d]+'?|true|false)",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - Stacked Queries",
        "score": 9,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r";\s*(select|insert|update|delete|drop|exec|execute)",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - Sleep Function",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(sleep\s*\(|benchmark\s*\(|pg_sleep\s*\()",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - Error Based",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(extractvalue|updatexml|floor\s*\(rand)",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - System Functions",
        "score": 7,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(version\s*\(|database\s*\(|user\s*\(|@@version|@@hostname)",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - Information Schema",
        "score": 9,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"information_schema",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - LOAD_FILE",
        "score": 9,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"load_file\s*\(",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - INTO OUTFILE",
        "score": 10,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"into\s+(outfile|dumpfile)",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - xp_cmdshell",
        "score": 10,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(xp_cmdshell|sp_executesql|xp_regread)",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - Hex Encoding",
        "score": 5,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"0x[0-9a-f]{4,}",
            re.IGNORECASE
        )
    },

    {
        "name": "SQLi - Obfuscation Functions",
        "score": 6,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"\b(char|concat|group_concat|substring|ascii|ord)\s*\(",
            re.IGNORECASE
        )
    },

    # ========================================================
    # XSS
    # ========================================================

    {
        "name": "XSS - Script Tag",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"<\s*script",
            re.IGNORECASE
        )
    },

    {
        "name": "XSS - Event Handler",
        "score": 7,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"on\w+\s*=",
            re.IGNORECASE
        )
    },

    {
        "name": "XSS - Javascript URI",
        "score": 7,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"javascript:",
            re.IGNORECASE
        )
    },

    {
        "name": "XSS - VBScript URI",
        "score": 6,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"vbscript:",
            re.IGNORECASE
        )
    },

    {
        "name": "XSS - Data URI",
        "score": 6,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"data:text\/html",
            re.IGNORECASE
        )
    },

    {
        "name": "XSS - Dangerous HTML Tags",
        "score": 7,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"<\s*(iframe|object|embed|link|meta|base)",
            re.IGNORECASE
        )
    },

    {
        "name": "XSS - JS Execution Functions",
        "score": 7,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(eval\s*\(|Function\s*\(|setTimeout\s*\(|setInterval\s*\()",
            re.IGNORECASE
        )
    },

    {
        "name": "XSS - Cookie Theft",
        "score": 7,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(document\.cookie|localStorage|sessionStorage)",
            re.IGNORECASE
        )
    },

    {
        "name": "XSS - SVG Payload",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"<svg[\s\S]*?on\w+=",
            re.IGNORECASE
        )
    },

    {
        "name": "XSS - Template Injection",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(\{\{.*?\}\}|\$\{.*?\}|<%.*?%>)",
            re.IGNORECASE
        )
    },

    # ========================================================
    # LFI / PATH TRAVERSAL
    # ========================================================

    {
        "name": "LFI - Directory Traversal",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(\.\.[\\/]){2,}",
            re.IGNORECASE
        )
    },

    {
        "name": "LFI - Linux Sensitive Files",
        "score": 9,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(/etc/passwd|/etc/shadow|/proc/self/environ)",
            re.IGNORECASE
        )
    },

    {
        "name": "LFI - Windows Sensitive Files",
        "score": 9,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(boot\.ini|win\.ini|system32)",
            re.IGNORECASE
        )
    },

    {
        "name": "LFI - PHP Wrappers",
        "score": 9,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"php://(input|filter|data|memory)",
            re.IGNORECASE
        )
    },

    {
        "name": "LFI - Dangerous Wrappers",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(file|zip|phar|expect|data):\/\/",
            re.IGNORECASE
        )
    },

    {
        "name": "LFI - Null Byte",
        "score": 7,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(%00|\\x00)",
            re.IGNORECASE
        )
    },

    # ========================================================
    # RCE
    # ========================================================

    {
        "name": "RCE - Shell Chaining",
        "score": 9,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(;|\||&&|\|\||`|\$\()\s*(ls|cat|id|whoami|wget|curl|bash|sh|nc|python|perl|php)\b",
            re.IGNORECASE
        )
    },

    {
        "name": "RCE - Dangerous Network Tools",
        "score": 9,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"\b(wget|curl|nc|ncat|netcat|telnet)\b",
            re.IGNORECASE
        )
    },

    {
        "name": "RCE - PHP Functions",
        "score": 10,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"\b(system|exec|passthru|shell_exec|popen|proc_open)\s*\(",
            re.IGNORECASE
        )
    },

    {
        "name": "RCE - Python Functions",
        "score": 10,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(os\.system|subprocess\.Popen|subprocess\.run)",
            re.IGNORECASE
        )
    },

    {
        "name": "RCE - Reverse Shell",
        "score": 10,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(/dev/tcp/|bash\s+-i|/bin/bash|/bin/sh)",
            re.IGNORECASE
        )
    },

    {
        "name": "RCE - Base64 Payload",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"base64\s*(-d|--decode)",
            re.IGNORECASE
        )
    },

    # ========================================================
    # SSRF
    # ========================================================

    {
        "name": "SSRF - Localhost Access",
        "score": 6,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(https?:\/\/)?(localhost|127\.0\.0\.1|0\.0\.0\.0|::1)(:\d+)?",
            re.IGNORECASE
        )
    },

    {
        "name": "SSRF - Internal IP",
        "score": 7,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)",
            re.IGNORECASE
        )
    },

    {
        "name": "SSRF - Cloud Metadata",
        "score": 10,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(169\.254\.169\.254|metadata\.google\.internal)",
            re.IGNORECASE
        )
    },

    {
        "name": "SSRF - Dangerous Schemes",
        "score": 8,
        "targets": ["ARGS", "BODY"],
        "pattern": re.compile(
            r"(gopher|dict|ldap|sftp|tftp):\/\/",
            re.IGNORECASE
        )
    },

    {
        "name": "SSRF - URL Parameters",
        "score": 5,
        "targets": ["ARGS"],
        "pattern": re.compile(
            r"(url|redirect|next|dest|target)=https?:\/\/",
            re.IGNORECASE
        )
    },

    # ========================================================
    # XXE
    # ========================================================

    {
        "name": "XXE - DOCTYPE ENTITY",
        "score": 10,
        "targets": ["BODY"],
        "pattern": re.compile(
            r"<!DOCTYPE[^>]*<!ENTITY",
            re.IGNORECASE
        )
    },

    {
        "name": "XXE - ENTITY SYSTEM",
        "score": 10,
        "targets": ["BODY"],
        "pattern": re.compile(
            r"<!ENTITY\s+.*SYSTEM",
            re.IGNORECASE
        )
    },

    {
        "name": "XXE - ENTITY PUBLIC",
        "score": 9,
        "targets": ["BODY"],
        "pattern": re.compile(
            r"<!ENTITY\s+.*PUBLIC",
            re.IGNORECASE
        )
    },

    {
        "name": "XXE - XInclude",
        "score": 8,
        "targets": ["BODY"],
        "pattern": re.compile(
            r"<xi:include|xmlns:xi",
            re.IGNORECASE
        )
    },

    # ========================================================
    # SCANNERS
    # ========================================================

    {
        "name": "Scanner - SQLMap",
        "score": 10,
        "targets": ["HEADERS", "ARGS"],
        "pattern": re.compile(
            r"sqlmap",
            re.IGNORECASE
        )
    },

    {
        "name": "Scanner - Nikto",
        "score": 10,
        "targets": ["HEADERS"],
        "pattern": re.compile(
            r"nikto",
            re.IGNORECASE
        )
    },

    {
        "name": "Scanner - Pentest Tools",
        "score": 8,
        "targets": ["HEADERS"],
        "pattern": re.compile(
            r"(nmap|masscan|zgrab|acunetix|nessus|openvas|ffuf|wfuzz|gobuster)",
            re.IGNORECASE
        )
    },

    {
        "name": "Scanner - Fuzzing Payload",
        "score": 6,
        "targets": ["ARGS"],
        "pattern": re.compile(
            r"(\.\./){4,}",
            re.IGNORECASE
        )
    }
]

# ============================================================
# BLOCK PAGE
# ============================================================

BLOCK_PAGE = b"""
<!DOCTYPE html>
<html lang='en'>

<head>

<meta charset='utf-8'>

<title>403 Forbidden</title>

<style>

body{
    background:#0f1117;
    color:#e5e5e5;
    font-family:Arial;
    display:flex;
    justify-content:center;
    align-items:center;
    height:100vh;
    margin:0;
}

.box{
    text-align:center;
    max-width:650px;
}

h1{
    color:#ff4d4d;
}

.rule{
    margin-top:20px;
    background:#1b1f27;
    padding:15px;
    border-radius:8px;
}

</style>

</head>

<body>

<div class='box'>

<h1>403 - Request Blocked</h1>

<p>Your request triggered WAF security rules.</p>

<div class='rule'>
RULE_NAME
</div>

</div>

</body>
</html>
"""

# ============================================================
# DETECTION ENGINE
# ============================================================

class DetectionResult:

    def __init__(self):

        self.score = 0
        self.matches = []

    def add(self, rule_name, payload, score):

        self.matches.append({
            "rule": rule_name,
            "payload": payload,
            "score": score
        })

        self.score += score

    @property
    def blocked(self):

        return self.score >= BLOCK_THRESHOLD

# ============================================================
# NORMALIZATION
# ============================================================

def normalize(value: str):

    decoded = unquote(value)

    double_decoded = unquote(decoded)

    return list(set([
        value,
        decoded,
        double_decoded
    ]))

# ============================================================
# INSPECTION
# ============================================================

def inspect_value(value: str, zone: str):

    result = DetectionResult()

    for variant in normalize(value):

        for rule in RULES:

            if zone not in rule["targets"]:
                continue

            match = rule["pattern"].search(variant)

            if match:

                result.add(
                    rule["name"],
                    match.group(0),
                    rule["score"]
                )

    return result

# ============================================================
# WAF HANDLER
# ============================================================

class WAFHandler(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"
    
    def log_attack(self, ip, result):

        for match in result.matches:

            logger.warning(
                f"[BLOCKED] "
                f"IP={ip} | "
                f"Rule={match['rule']} | "
                f"Score={match['score']} | "
                f"Payload={repr(match['payload'])}"
            )

            print(
                f"BLOCKED | "
                f"IP={ip} | "
                f"Rule={match['rule']} | "
                f"Payload={repr(match['payload'])}"
            )

    def send_block_page(self, result):

        rules = ", ".join([
            x["rule"] for x in result.matches
        ])

        body = BLOCK_PAGE.replace(
            b"RULE_NAME",
            rules.encode()
        )

        self.send_response(403)

        self.send_header(
            "Content-Type",
            "text/html; charset=utf-8"
        )

        self.send_header(
            "Content-Length",
            str(len(body))
        )

        self.end_headers()

        self.wfile.write(body)

    def _send_ban_page(self, ip):

        body = f"""
    <!DOCTYPE html>
    <html lang='en'>
    <head>
    <meta charset='utf-8'>
    <title>403 - IP Banned</title>
    <style>
    body{{
        background:#0f1117;
        color:#e5e5e5;
        font-family:Arial;
        display:flex;
        justify-content:center;
        align-items:center;
        height:100vh;
        margin:0;
    }}
    .box{{text-align:center;max-width:650px;}}
    h1{{color:#ff4d4d;}}
    .info{{
        margin-top:20px;
        background:#1b1f27;
        padding:15px;
        border-radius:8px;
        font-family:monospace;
    }}
    </style>
    </head>
    <body>
    <div class='box'>
    <h1>⛔ IP Banned</h1>
    <p>Your IP address has been banned due to repeated malicious activity.</p>
    <div class='info'>
    IP: {ip}<br>
    Score cumulatif: {ip_scores.get(ip, 0)}<br>
    Seuil de ban: {BAN_THRESHOLD}
    </div>
    </div>
    </body>
    </html>
    """.encode()

        self.send_response(403)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def inspect_query_parameters(self):

        parsed = urlparse(self.path)

        params = parse_qs(parsed.query)

        result = DetectionResult()

        for _, values in params.items():

            for value in values:

                current = inspect_value(value, "ARGS")

                result.score += current.score

                result.matches.extend(current.matches)

        return result

    def inspect_headers(self):

        result = DetectionResult()

        for header_name, header_value in self.headers.items():

            if header_name.lower() not in INSPECT_HEADERS:
                continue

            current = inspect_value(
                header_value,
                "HEADERS"
            )

            result.score += current.score

            result.matches.extend(current.matches)

        return result

    def inspect_body(self, body):

        result = DetectionResult()

        if not body:
            return result

        try:

            decoded = body.decode(
                "utf-8",
                errors="replace"
            )

        except:
            return result

        current = inspect_value(
            decoded,
            "BODY"
        )

        result.score += current.score

        result.matches.extend(current.matches)

        return result

    def merge_results(self, *results):

        merged = DetectionResult()

        for result in results:

            merged.score += result.score

            merged.matches.extend(result.matches)

        return merged
    
    

    def forward_request(self, method, body=b""):
        url = f"http://{TARGET_HOST}:{TARGET_PORT}{self.path}"

        headers = {}
        for k, v in self.headers.items():
            key_lower = k.lower()

            if key_lower in ["host", "content-length"]:
                continue

            if key_lower == "origin":
                headers[k] = f"http://{TARGET_HOST}:{TARGET_PORT}"
                continue

            if key_lower == "referer":
                v = v.replace(
                    f"http://localhost:{WAF_PORT}",
                    f"http://{TARGET_HOST}:{TARGET_PORT}"
                ).replace(
                    f"http://127.0.0.1:{WAF_PORT}",
                    f"http://{TARGET_HOST}:{TARGET_PORT}"
                )
                headers[k] = v
                continue

            headers[k] = v

        headers["Host"] = f"{TARGET_HOST}:{TARGET_PORT}"

        class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(NoRedirectHandler())

        request = urllib.request.Request(
            url=url,
            data=body if body else None,
            headers=headers,
            method=method
        )

        try:
            with opener.open(request, timeout=10) as response:
                resp_status = response.status
                resp_headers = response.getheaders()
                resp_body = response.read()

                self.send_response(resp_status)

                for k, v in resp_headers:
                    if k.lower() in ("transfer-encoding", "connection", "keep-alive", "content-length"):
                        continue

                    # ✅ Réécriture du Set-Cookie pour aligner sur le domaine du WAF
                    if k.lower() == "set-cookie":
                        v = v.replace(
                            f"domain={TARGET_HOST}", 
                            "domain=localhost"
                        )
                        # ✅ Supprimer SameSite=Strict qui bloque les cookies cross-origin
                        v = v.replace("SameSite=Strict", "SameSite=Lax")

                    # ✅ Réécriture des Location pour pointer vers le WAF
                    if k.lower() == "location":
                        v = v.replace(
                            f"http://{TARGET_HOST}:{TARGET_PORT}",
                            f"http://localhost:{WAF_PORT}"
                        )

                    self.send_header(k, v)

                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                self.wfile.write(resp_body)

        except urllib.error.HTTPError as e:
            self.send_response(e.code)

            for k, v in e.headers.items():
                if k.lower() in ("transfer-encoding", "connection", "content-length"):
                    continue

                # ✅ Même réécriture pour les réponses d'erreur (302 login)
                if k.lower() == "set-cookie":
                    v = v.replace(
                        f"domain={TARGET_HOST}",
                        "domain=localhost"
                    )
                    v = v.replace("SameSite=Strict", "SameSite=Lax")

                if k.lower() == "location":
                    v = v.replace(
                        f"http://{TARGET_HOST}:{TARGET_PORT}",
                        f"http://localhost:{WAF_PORT}"
                    )

                self.send_header(k, v)

            err_body = e.read()
            self.send_header("Content-Length", str(len(err_body)))
            self.end_headers()
            self.wfile.write(err_body)

        except urllib.error.URLError as e:
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"WAF Error: Backend unreachable ({e.reason})".encode())

        except Exception as e:
            print(f"[!] Proxy error: {e}")
            if not self.wfile.closed:
                try:
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(b"WAF: Internal Server Error")
                except:
                    pass
    def process_request(self, method):

        ip = self.client_address[0]

        # ── Vérification banlist ──────────────────────────────
        with ip_lock:
            if ip in ip_banlist:
                self._send_ban_page(ip)
                logger.warning(f"[BANNED] IP={ip} | {method} {self.path}")
                print(f"BANNED  | IP={ip} | {method} {self.path}")
                return

        body = b""

        if method in ["POST", "PUT"]:
            length = int(self.headers.get("Content-Length", 0))
            if length > 0:
                body = self.rfile.read(length)

        query_result  = self.inspect_query_parameters()
        header_result = self.inspect_headers()
        body_result   = self.inspect_body(body)

        final_result = self.merge_results(
            query_result,
            header_result,
            body_result
        )

        # ── Mise à jour du score cumulatif ───────────────────
        if final_result.score > 0:
            with ip_lock:

                # Reset si TTL dépassé
                if SCORE_TTL is not None:
                    last = ip_last_seen.get(ip, 0)
                    if time.time() - last > SCORE_TTL:
                        ip_scores[ip] = 0

                ip_scores[ip] = ip_scores.get(ip, 0) + final_result.score
                ip_last_seen[ip] = time.time()
                cumulative = ip_scores[ip]

                # Ban si score cumulatif dépasse le seuil
                if cumulative >= BAN_THRESHOLD and ip not in ip_banlist:
                    ip_banlist.add(ip)
                    logger.warning(
                        f"[BANNED] IP={ip} | "
                        f"CumulativeScore={cumulative} | "
                        f"Threshold={BAN_THRESHOLD}"
                    )
                    print(
                        f"{'='*60}\n"
                        f"⛔ BAN | IP={ip} | "
                        f"Score cumulatif={cumulative}\n"
                        f"{'='*60}"
                    )
        else:
            with ip_lock:
                cumulative = ip_scores.get(ip, 0)

        # ── Affichage console enrichi ─────────────────────────
        cumul_display = ip_scores.get(ip, 0)

        if final_result.blocked:

            self.log_attack(ip, final_result)

            # Affichage du score cumulatif dans les logs
            logger.warning(
                f"[CUMULATIVE] IP={ip} | "
                f"TotalScore={cumul_display}"
            )

            if MODE == "BLOCK":
                self.send_block_page(final_result)
                return

        # Log enrichi avec score cumulatif
        status = "BLOCKED" if final_result.blocked and MODE == "MONITOR" else "OK"
        print(
            f"{status:<7} | "
            f"{method} {self.path} | "
            f"Score={final_result.score} | "
            f"Cumul={cumul_display} | "
            f"IP={ip}"
        )

        self.forward_request(method, body)
    def do_GET(self):
        self.process_request("GET")

    def do_POST(self):
        self.process_request("POST")

    def do_PUT(self):
        self.process_request("PUT")

    def do_DELETE(self):
        self.process_request("DELETE")

    def log_message(self, format, *args):
        pass

# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("CUSTOM PYTHON WAF — ENSAM CASABLANCA")
    print("=" * 70)

    print(
        f"Listening : "
        f"http://{WAF_HOST}:{WAF_PORT}"
    )

    print(
        f"Backend   : "
        f"http://{TARGET_HOST}:{TARGET_PORT}"
    )

    print(f"Mode      : {MODE}")

    print(
        f"Threshold : "
        f"{BLOCK_THRESHOLD}"
    )

    print(
        f"Rules     : "
        f"{len(RULES)}"
    )

    print("=" * 70)

    server = ThreadingHTTPServer(
    (WAF_HOST, WAF_PORT),
    WAFHandler
)

    try:

        server.serve_forever()

    except KeyboardInterrupt:

        print("\nStopping WAF...")

        server.server_close()