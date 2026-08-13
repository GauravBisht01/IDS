# ids_app.py
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import pymysql
from datetime import datetime
import requests
import re
import ipaddress

app = Flask(__name__)
CORS(app)

# ---------- MySQL config ----------
DB_HOST = "127.0.0.1"
DB_USER = "root"
DB_PASS = ""          # set your MySQL password
DB_NAME = "honeypot_db"
DB_PORT = 3306
CHARSET = "utf8mb4"

def get_conn():
    return pymysql.connect(host=DB_HOST, user=DB_USER, password=DB_PASS,
                           database=DB_NAME, port=DB_PORT, charset=CHARSET,
                           cursorclass=pymysql.cursors.DictCursor, autocommit=True)

# ---------- Rate & brute state ----------
brute_window = {}
BRUTE_THRESHOLD = 5
BRUTE_WINDOW_SECONDS = 60

rate_window = {}
RATE_THRESHOLD = 50
RATE_WINDOW_SECONDS = 60

# ---------- Signatures ----------
SIG_SQLI = [r"union\s+select", r"select\s+.*\s+from", r"or\s+1=1", r"sleep\(", r"benchmark\("]
SIG_XSS = [r"<script\b", r"onerror\s*=", r"javascript:"]
SIG_TRAVERSAL = [r"\.\./", r"\.\.\\\\"]
SIG_CMD_INJ = [r"\b(;|\|\||\&\&)\b", r"`.*?`"]
SIG_FILE_OPS = [r"etc/passwd", r"/etc/shadow"]

sig_patterns = {
    'sql_injection': [re.compile(x, re.IGNORECASE) for x in SIG_SQLI],
    'xss': [re.compile(x, re.IGNORECASE) for x in SIG_XSS],
    'lfi_traversal': [re.compile(x, re.IGNORECASE) for x in SIG_TRAVERSAL],
    'cmd_injection': [re.compile(x, re.IGNORECASE) for x in SIG_CMD_INJ],
    'file_ops': [re.compile(x, re.IGNORECASE) for x in SIG_FILE_OPS],
}

# ---------- GeoIP ----------
def is_private_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False

def geoip_lookup(ip):
    if not ip or ip == 'client' or is_private_ip(ip):
        return {}
    try:
        r = requests.get(f"https://ipapi.co/{ip}/json/", timeout=2)
        if r.status_code == 200:
            data = r.json()
            return {
                'country': data.get('country_name'),
                'region': data.get('region'),
                'city': data.get('city')
            }
    except Exception:
        pass
    return {}

# ---------- Technique detection ----------
def detect_technique(detail):
    d = (detail or '').lower()
    found = []
    for name, patterns in sig_patterns.items():
        for p in patterns:
            if p.search(d):
                found.append(name)
                break
    if 'passwd' in d or 'shadow' in d:
        found.append('sensitive_file_probe')
    return found

# ---------- Analyze & enrich ----------
def analyze_and_enrich(payload):
    payload['severity'] = 'low'
    payload['technique'] = ''
    payload['risk_score'] = 1

    etype = (payload.get('type') or '').lower()
    detail = (payload.get('detail') or '')

    now = int(payload.get('ts', int(datetime.utcnow().timestamp())))
    ip = payload.get('ip', 'unknown')

    # Rate detection
    rw = rate_window.setdefault(ip, [])
    rw.append(now)
    rw = [t for t in rw if now - t <= RATE_WINDOW_SECONDS]
    rate_window[ip] = rw
    if len(rw) > RATE_THRESHOLD:
        payload['severity'] = 'high'
        payload['technique'] = payload.get('technique') or 'high_rate'
        payload['risk_score'] = max(payload['risk_score'], 70)

    # Brute force detection
    if etype == 'auth_failed':
        bucket = brute_window.setdefault(ip, [])
        bucket.append(now)
        bucket = [t for t in bucket if now - t <= BRUTE_WINDOW_SECONDS]
        brute_window[ip] = bucket
        if len(bucket) >= BRUTE_THRESHOLD:
            payload['severity'] = 'high'
            payload['technique'] = 'bruteforce'
            payload['risk_score'] = max(payload['risk_score'], 80)

    # Signature detection
    techniques = detect_technique(detail)
    if techniques:
        payload['technique'] = (payload.get('technique') or '') + (',' if payload.get('technique') else '') + ','.join(techniques)
        if 'sql_injection' in techniques or 'cmd_injection' in techniques:
            payload['severity'] = 'high'
            payload['risk_score'] = max(payload['risk_score'], 85)
        elif 'xss' in techniques or 'lfi_traversal' in techniques:
            if payload.get('severity') != 'high':
                payload['severity'] = 'medium'
            payload['risk_score'] = max(payload['risk_score'], 40)

    # GeoIP
    geo = geoip_lookup(ip)
    payload['geo_country'] = geo.get('country') if geo else None
    payload['geo_region']  = geo.get('region') if geo else None
    payload['geo_city']    = geo.get('city') if geo else None

    return payload

# ---------- Save log ----------
def save_log_mysql(obj):
    sql = """
    INSERT INTO ids_logs (ts, ip, event_type, detail, severity, technique, risk_score, geo_country, geo_region, geo_city)
    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
    """
    params = (
        obj.get('ts', int(datetime.utcnow().timestamp())),
        obj.get('ip'),
        obj.get('type'),
        obj.get('detail'),
        obj.get('severity'),
        obj.get('technique'),
        obj.get('risk_score'),
        obj.get('geo_country'),
        obj.get('geo_region'),
        obj.get('geo_city'),
    )
    conn = None
    try:
        conn = get_conn()
        with conn.cursor() as cur:
            cur.execute(sql, params)
    except Exception as e:
        print("[IDS][DB] Error saving log:", e)
    finally:
        if conn:
            conn.close()

# ---------- Routes ----------
@app.route('/ingest_log', methods=['POST'])
def ingest_log():
    data = request.get_json(force=True)
    if not data:
        return jsonify({'status':'error','reason':'no json'}), 400
    rec = {
        'ts': int(data.get('ts', int(datetime.utcnow().timestamp()))),
        'ip': data.get('ip','unknown'),
        'type': data.get('type','log'),
        'detail': data.get('detail','')
    }
    rec = analyze_and_enrich(rec)
    save_log_mysql(rec)
    return jsonify({'status':'ok'}), 201

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/analysis')
def analysis():
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute('SELECT id, ts, ip, event_type, detail, severity, technique, risk_score, geo_country, geo_region, geo_city FROM ids_logs ORDER BY ts DESC LIMIT 500')
            rows = cur.fetchall()
    finally:
        conn.close()
    return render_template('analysis.html', rows=rows)

# ---------- Jinja filter ----------
@app.template_filter('datetime')
def _format_ts(ts):
    try:
        return datetime.utcfromtimestamp(int(ts)).strftime('%Y-%m-%d %H:%M:%S UTC')
    except:
        return ts

if __name__ == '__main__':
    app.run(port=5500, debug=True)
