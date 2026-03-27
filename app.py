from flask import Flask, request, render_template, jsonify
import sqlite3
from datetime import datetime
import os
import joblib
import numpy as np
import pandas as pd
import json
from attacker import attacker_sim

app = Flask(__name__)

try:
    model = joblib.load('models/random_forest_http.pkl')
    
    with open('models/http_feature_names.txt', 'r') as f:
        feature_names = [line.strip() for line in f]
    
    if os.path.exists('models/config_http.json'):
        with open('models/config_http.json', 'r') as f:
            model_config = json.load(f)
        print(f"Model loaded successfully!")
        print(f"Accuracy: {model_config.get('accuracy', 0):.2%}")
        print(f"ROC-AUC: {model_config.get('roc_auc', 0):.4f}")
        
except Exception as e:
    print(f"Error loading model: {e}")
    model = None
    feature_names = []


def init_db():
    conn = sqlite3.connect('attack_logs.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip_address TEXT,
            method TEXT,
            path TEXT,
            query_params TEXT,
            user_agent TEXT,
            threat_status TEXT,
            ml_analysis TEXT,
            confidence TEXT
        )
    ''')
    conn.commit()
    conn.close()


def calculate_entropy(text):
    if not text:
        return 0
    entropy = 0
    for x in range(256):
        p_x = text.count(chr(x)) / len(text)
        if p_x > 0:
            entropy += - p_x * np.log2(p_x)
    return entropy

def extract_http_features(request):
    path = request.path
    query = request.query_string.decode('utf-8')
    query_lower = query.lower()
    path_lower = path.lower()
    
    features = {
        'path_length': len(path),
        'query_length': len(query),
        'num_params': query.count('&') + 1 if query else 0,
        'num_special_chars': sum(query.count(c) for c in "';\"<>{}[]()"),
        'has_quote': 1 if "'" in query or '"' in query else 0,
        'has_or': 1 if ' or ' in query_lower or 'or 1=1' in query_lower else 0,
        'has_union': 1 if 'union' in query_lower else 0,
        'has_select': 1 if 'select' in query_lower else 0,
        'has_comment': 1 if '--' in query or '/*' in query or '#' in query else 0,
        'has_equals': query.count('='),
        'has_script': 1 if 'script>' in query_lower else 0,
        'has_javascript': 1 if 'javascript:' in query_lower else 0,
        'has_onerror': 1 if 'onerror' in query_lower else 0,
        'has_alert': 1 if 'alert(' in query_lower else 0,
        'has_html_tags': 1 if '<' in query and '>' in query else 0,
        'has_dotdot': query.count('..'),
        'has_slash': query.count('/') + query.count('\\'),
        'has_etc': 1 if '/etc/' in query_lower or 'etc/' in query_lower else 0,
        'has_system': 1 if 'system32' in query_lower or 'windows' in query_lower else 0,
        'has_semicolon': query.count(';'),
        'has_pipe': query.count('|'),
        'has_ampersand': query.count('&&'),
        'has_cat': 1 if 'cat ' in query_lower or '| cat' in query_lower else 0,
        'has_ls': 1 if ' ls' in query_lower else 0,
        'has_cmd': 1 if 'cmd=' in query_lower or 'exec' in query_lower else 0,
        'has_asterisk': query.count('*'),
        'has_uid': 1 if 'uid=' in query_lower else 0,
        'has_ldap_pattern': 1 if '*)(' in query else 0,
        'has_admin': 1 if 'admin' in query_lower or 'admin' in path_lower else 0,
        'has_root': 1 if 'root' in query_lower else 0,
        'has_password': 1 if 'password' in query_lower or 'passwd' in query_lower else 0,
        'avg_word_length': np.mean([len(w) for w in query.split('&')]) if query else 0,
        'entropy': calculate_entropy(query) if query else 0,
    }
    
    df = pd.DataFrame([features])
    return df[feature_names]


def detect_anomaly_ml(request):
    if model is None:
        return "ERROR", "Model not loaded", "Low"
    
    try:
        features = extract_http_features(request)
        
        prediction = model.predict(features)[0]
        confidence_scores = model.predict_proba(features)[0]
        
        attack_confidence = confidence_scores[1] * 100
        
        query = request.query_string.decode('utf-8').lower()
        attack_types = []
        
        if features['has_quote'].values[0] or features['has_or'].values[0] or features['has_union'].values[0]:
            attack_types.append("SQL Injection")
        if features['has_script'].values[0] or features['has_javascript'].values[0] or features['has_alert'].values[0]:
            attack_types.append("XSS")
        if features['has_dotdot'].values[0] > 0 or features['has_etc'].values[0]:
            attack_types.append("Directory Traversal")
        if features['has_semicolon'].values[0] or features['has_pipe'].values[0] or features['has_cat'].values[0]:
            attack_types.append("Command Injection")
        if features['has_ldap_pattern'].values[0]:
            attack_types.append("LDAP Injection")
        
        attack_type = " + ".join(attack_types) if attack_types else "Anomaly"
        
        if prediction == 0:
            status = "SAFE"
            analysis = "Normal HTTP traffic pattern detected by ML"
            confidence = f"High ({confidence_scores[0]:.1%})"
            
        elif attack_confidence < 100:
            status = "SUSPICIOUS"
            if attack_types:
                analysis = f"Potential {attack_type} - requires monitoring"
            else:
                analysis = "Suspicious pattern detected by ML model"
            confidence = f"Medium ({attack_confidence:.1f}%)"
            
        else:
            status = "CRITICAL THREAT"
            if attack_types:
                analysis = f"{attack_type} detected by Random Forest ML"
            else:
                analysis = "HTTP Attack detected by Random Forest ML"
            confidence = f"High ({attack_confidence:.0f}%)"
        
        return status, analysis, confidence
        
    except Exception as e:
        print(f"Error in ML detection: {e}")
        return "ERROR", f"Detection failed: {str(e)}", "Low"


@app.before_request
def log_and_analyze():
    if request.path.startswith('/static') or request.path == '/admin-dashboard' or request.path == '/get-logs':
        return
    
    threat_status, ml_analysis, confidence = detect_anomaly_ml(request)
    
    conn = sqlite3.connect('attack_logs.db')
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO logs (timestamp, ip_address, method, path, query_params, user_agent, threat_status, ml_analysis, confidence)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        request.remote_addr,
        request.method,
        request.path,
        str(dict(request.args)),
        request.headers.get('User-Agent', 'Unknown'),
        threat_status,
        ml_analysis,
        confidence
    ))
    conn.commit()
    conn.close()


@app.route('/')
def home():
    return render_template('index.html')

'''@app.route('/login')
def login():
    username = request.args.get('username', '')
    return render_template('login.html', username=username)'''

@app.route('/search')
def search():
    return render_template('index.html')

@app.route('/admin-dashboard')
def dashboard():
    return render_template('dashboard.html')

@app.route("/attacker-perform")
def perform_attacks():
    attacker_sim()
    return render_template("dashboard.html")

@app.route('/get-logs')
def get_logs():
    conn = sqlite3.connect('attack_logs.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM logs ORDER BY id DESC')
    logs = cursor.fetchall()
    conn.close()
    
    log_list = []
    for log in logs:
        log_list.append({
            'id': log[0],
            'timestamp': log[1],
            'ip_address': log[2],
            'method': log[3],
            'path': log[4],
            'query_params': log[5],
            'user_agent': log[6],
            'threat_status': log[7],
            'ml_analysis': log[8],
            'confidence': log[9]
        })
    
    return jsonify(log_list)

@app.route('/get-all-logs')
def get_all_logs():
    conn = sqlite3.connect('attack_logs.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM logs ORDER BY id DESC')
    logs = cursor.fetchall()
    conn.close()
    
    log_list = []
    for log in logs:
        log_list.append({
            'id': log[0],
            'timestamp': log[1],
            'ip_address': log[2],
            'method': log[3],
            'path': log[4],
            'query_params': log[5],
            'user_agent': log[6],
            'threat_status': log[7],
            'ml_analysis': log[8],
            'confidence': log[9]
        })
    
    return jsonify(log_list)

@app.route('/table')
def table_view():
    return render_template('table.html')

if __name__ == '__main__':
    init_db()
    print("="*60)
    print("Network Anomaly Detection with Random Forest")
    print("HTTP Attack Detection Model")
    print("Dashboard: http://127.0.0.1:5000/admin-dashboard")
    print("="*60)
    app.run(debug=True, port=5000, host='0.0.0.0')
