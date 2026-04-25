from flask import Flask, render_template, request, jsonify
import random
import re
from urllib.parse import urlparse
import base64

app = Flask(__name__)

# ---------------- ROUTES ----------------

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/password-lab')
def password_lab():
    return render_template('password_lab.html')

@app.route('/phishing-lab')
def phishing_lab():
    return render_template('phishing_lab.html')

@app.route('/encryption-lab')
def encryption_lab():
    return render_template('encryption_lab.html')


# ---------------- PASSWORD ANALYSIS ----------------

@app.route('/analyze', methods=['POST'])
def analyze():
    password = request.json['password']

    length = len(password)

    charset = 0
    if any(c.islower() for c in password): charset += 26
    if any(c.isupper() for c in password): charset += 26
    if any(c.isdigit() for c in password): charset += 10
    if any(not c.isalnum() for c in password): charset += 32

    combinations = (charset ** length) if charset else 1

    # assume 1 billion guesses/sec
    seconds = combinations / 1e9

    if seconds < 60:
        strength = "Weak 🔴"
        time = "Seconds"
    elif seconds < 3600:
        strength = "Medium 🟡"
        time = "Minutes"
    elif seconds < 86400:
        strength = "Strong 🟢"
        time = "Hours"
    else:
        strength = "Very Strong 🔐"
        time = "Years"

    return jsonify({
        "strength": strength,
        "time": time
    })


# ---------------- PASSWORD GENERATOR ----------------

@app.route('/generate')
def generate():
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
    password = "".join(random.choice(chars) for _ in range(12))
    return jsonify({"password": password})


# ---------------- PHISHING DETECTION ----------------

@app.route('/check_url', methods=['POST'])
def check_url():
    url = request.json['url']

    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    score = 0
    features = {}

    # IP check
    if re.match(r"\d+\.\d+\.\d+\.\d+", domain):
        features["IP Address Used"] = 1
        score += 2
    else:
        features["IP Address Used"] = 0

    # Suspicious words
    suspicious_words = ["login", "verify", "secure", "update", "bank"]
    if any(word in url.lower() for word in suspicious_words):
        features["Suspicious Keywords"] = 1
        score += 1
    else:
        features["Suspicious Keywords"] = 0

    # Too many dots
    if domain.count('.') > 2:
        features["Too Many Subdomains"] = 1
        score += 1
    else:
        features["Too Many Subdomains"] = 0

    # @ symbol
    if '@' in url:
        features["@ Symbol Attack"] = 1
        score += 2
    else:
        features["@ Symbol Attack"] = 0

    # HTTPS
    if not url.startswith("https"):
        features["No HTTPS"] = 1
        score += 1
    else:
        features["No HTTPS"] = 0

    # Risk %
    risk = min(score * 20, 100)

    if risk > 70:
        verdict = "Phishing 🔴"
    elif risk > 40:
        verdict = "Suspicious 🟡"
    else:
        verdict = "Safe 🟢"

    return jsonify({
        "verdict": verdict,
        "risk": risk,
        "features": features
    })


# ---------------- ENCRYPTION ----------------

@app.route('/encrypt', methods=['POST'])
def encrypt():
    text = request.json['text']
    encoded = base64.b64encode(text.encode()).decode()
    return jsonify({"result": encoded})


@app.route('/decrypt', methods=['POST'])
def decrypt():
    text = request.json['text']
    try:
        decoded = base64.b64decode(text.encode()).decode()
        return jsonify({"result": decoded})
    except:
        return jsonify({"result": "Invalid input"})


# ---------------- RUN ----------------

if __name__ == "__main__":
    app.run(debug=True)