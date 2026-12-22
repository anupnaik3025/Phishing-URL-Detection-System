"""Flask interface for the URL-only phishing classifier."""
from pathlib import Path
import re
import joblib
from flask import Flask, render_template, request, jsonify
from feature_extractor import transform_urls

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "models" / "phishing_model.joblib"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

def load_bundle():
    if not MODEL_PATH.exists():
        return None
    return joblib.load(MODEL_PATH)

bundle = load_bundle()

def validate_url(value):
    value = (value or "").strip()
    if not value:
        return None, "Please enter a URL."
    if len(value) > 2048:
        return None, "URL is too long (maximum 2,048 characters)."
    if any(ch.isspace() for ch in value):
        return None, "Please enter a valid URL without spaces."
    candidate = value if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value) else "http://" + value
    if not re.match(r"^https?://[^/]+", candidate, re.IGNORECASE):
        return None, "Please enter a valid web address, such as example.com."
    return value, None

def predict_url(url):
    if bundle is None:
        raise RuntimeError("Model is not trained. Run python train_model.py first.")
    features = transform_urls([url])
    model = bundle["model"]
    prediction = int(model.predict(features)[0])  # 1 phishing, 0 legitimate
    confidence = None
    if hasattr(model, "predict_proba"):
        confidence = float(max(model.predict_proba(features)[0])) * 100
    return {
        "label": "Potentially Phishing" if prediction == 1 else "Likely Legitimate",
        "is_phishing": bool(prediction),
        "confidence": round(confidence, 1) if confidence is not None else None,
    }

@app.route("/", methods=["GET", "POST"])
def index():
    result, error, submitted = None, None, ""
    if request.method == "POST":
        submitted, error = validate_url(request.form.get("url"))
        if not error:
            try:
                result = predict_url(submitted)
            except RuntimeError as exc:
                error = str(exc)
    return render_template("index.html", result=result, error=error, submitted=submitted,
                           model_ready=bundle is not None)

@app.post("/api/predict")
def api_predict():
    payload = request.get_json(silent=True) or {}
    url, error = validate_url(payload.get("url"))
    if error:
        return jsonify({"error": error}), 400
    try:
        return jsonify({"url": url, **predict_url(url)})
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 503

@app.get("/health")
def health():
    return jsonify({"status": "ok", "model_ready": bundle is not None})

if __name__ == "__main__":
    app.run(debug=True)
