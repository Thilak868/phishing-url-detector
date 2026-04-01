"""
Phishing URL Detection API
Flask backend serving ML predictions with feature analysis.

Run: python3 app.py
API: http://localhost:5000
"""

import os
import pickle
import json
import re
from flask import Flask, request, jsonify, send_from_directory

from utils import analyze_url, features_to_vector

app = Flask(__name__, static_folder="../frontend", static_url_path="")

# ── Load model ────────────────────────────────────────────────────────────────
MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")

try:
    with open(MODEL_PATH, "rb") as f:
        model = pickle.load(f)
    print(f"✓ Model loaded from {MODEL_PATH}")
except FileNotFoundError:
    print("✗ model.pkl not found. Run train_model.py first.")
    model = None


# ── CORS helper ───────────────────────────────────────────────────────────────
def add_cors(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    response.headers["Access-Control-Allow-Methods"] = "POST, GET, OPTIONS"
    return response


@app.after_request
def after_request(response):
    return add_cors(response)


# ── Routes ────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory("../frontend", "index.html")


@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "model_loaded": model is not None,
        "version": "1.0.0",
    })


@app.route("/predict", methods=["POST", "OPTIONS"])
def predict():
    if request.method == "OPTIONS":
        return jsonify({}), 200

    if model is None:
        return jsonify({"error": "Model not loaded. Run train_model.py first."}), 503

    data = request.get_json(silent=True)
    if not data or "url" not in data:
        return jsonify({"error": "Request body must contain 'url' field."}), 400

    url = str(data["url"]).strip()
    if not url:
        return jsonify({"error": "URL cannot be empty."}), 400

    # Basic URL format check
    if len(url) > 2048:
        return jsonify({"error": "URL too long (max 2048 chars)."}), 400

    try:
        analysis = analyze_url(url)
        vector = [analysis["vector"]]

        proba = model.predict_proba(vector)[0]
        pred = model.predict(vector)[0]

        phishing_prob = float(proba[1])
        legitimate_prob = float(proba[0])

        # Confidence tiers
        if phishing_prob >= 0.85:
            verdict = "PHISHING"
            confidence_label = "High Confidence"
            severity = "high"
        elif phishing_prob >= 0.60:
            verdict = "SUSPICIOUS"
            confidence_label = "Medium Confidence"
            severity = "medium"
        elif phishing_prob >= 0.40:
            verdict = "UNCERTAIN"
            confidence_label = "Low Confidence"
            severity = "low"
        else:
            verdict = "LEGITIMATE"
            confidence_label = "High Confidence"
            severity = "safe"

        # Feature highlights for UI
        features = analysis["features"]
        feature_breakdown = [
            {
                "name": "URL Length",
                "value": int(features["url_length"]),
                "flag": features["url_length"] > 75,
                "note": f"{int(features['url_length'])} chars — {'long' if features['url_length'] > 75 else 'normal'}",
            },
            {
                "name": "HTTPS",
                "value": int(features["is_https"]),
                "flag": not features["is_https"],
                "note": "Encrypted" if features["is_https"] else "Not encrypted",
            },
            {
                "name": "Subdomains",
                "value": int(features["subdomain_count"]),
                "flag": features["subdomain_count"] > 2,
                "note": f"{int(features['subdomain_count'])} subdomain(s)",
            },
            {
                "name": "IP in Domain",
                "value": int(features["has_ip_address"]),
                "flag": bool(features["has_ip_address"]),
                "note": "Uses IP address" if features["has_ip_address"] else "Normal domain",
            },
            {
                "name": "Suspicious Keywords",
                "value": int(features["suspicious_keyword_count"]),
                "flag": features["suspicious_keyword_count"] >= 3,
                "note": f"{int(features['suspicious_keyword_count'])} keyword(s) detected",
            },
            {
                "name": "Domain Entropy",
                "value": round(features["domain_entropy"], 2),
                "flag": features["domain_entropy"] > 3.8,
                "note": f"Entropy {features['domain_entropy']:.2f} — {'high (randomized?)' if features['domain_entropy'] > 3.8 else 'normal'}",
            },
            {
                "name": "@ Symbol",
                "value": int(features["has_at_symbol"]),
                "flag": bool(features["has_at_symbol"]),
                "note": "Found (obfuscation trick)" if features["has_at_symbol"] else "Not found",
            },
            {
                "name": "Redirect Pattern",
                "value": int(features["has_redirect"]),
                "flag": bool(features["has_redirect"]),
                "note": "Redirect detected" if features["has_redirect"] else "No redirect",
            },
        ]

        return jsonify({
            "url": url,
            "verdict": verdict,
            "severity": severity,
            "confidence_label": confidence_label,
            "phishing_probability": round(phishing_prob * 100, 1),
            "legitimate_probability": round(legitimate_prob * 100, 1),
            "risk_factors": analysis["risk_factors"],
            "safe_factors": analysis["safe_factors"],
            "feature_breakdown": feature_breakdown,
        })

    except Exception as e:
        return jsonify({"error": f"Analysis failed: {str(e)}"}), 500


@app.route("/batch", methods=["POST", "OPTIONS"])
def batch_predict():
    """Analyze up to 10 URLs at once."""
    if request.method == "OPTIONS":
        return jsonify({}), 200

    if model is None:
        return jsonify({"error": "Model not loaded."}), 503

    data = request.get_json(silent=True)
    if not data or "urls" not in data:
        return jsonify({"error": "Request must contain 'urls' list."}), 400

    urls = data["urls"][:10]  # cap at 10
    results = []

    for url in urls:
        try:
            analysis = analyze_url(str(url).strip())
            vector = [analysis["vector"]]
            proba = model.predict_proba(vector)[0]
            phishing_prob = float(proba[1])

            if phishing_prob >= 0.85:
                verdict = "PHISHING"
                severity = "high"
            elif phishing_prob >= 0.60:
                verdict = "SUSPICIOUS"
                severity = "medium"
            elif phishing_prob >= 0.40:
                verdict = "UNCERTAIN"
                severity = "low"
            else:
                verdict = "LEGITIMATE"
                severity = "safe"

            results.append({
                "url": url,
                "verdict": verdict,
                "severity": severity,
                "phishing_probability": round(phishing_prob * 100, 1),
            })
        except Exception as e:
            results.append({"url": url, "error": str(e)})

    return jsonify({"results": results})


if __name__ == "__main__":
    print("\n🛡  Phishing URL Detector API")
    print("   http://localhost:5000\n")
    app.run(debug=True, host="0.0.0.0", port=5000)
