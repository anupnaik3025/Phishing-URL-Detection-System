"""Flask interface for URL threat analysis, link-error diagnostics, and ML classification."""
from pathlib import Path
import joblib
from flask import Flask, render_template, request, jsonify
from url_analyzer import analyze_url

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
    return value, None


def predict_url(url):
    return analyze_url(url, bundle)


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
    return render_template(
        "index.html",
        result=result,
        error=error,
        submitted=submitted or "",
        model_ready=bundle is not None,
    )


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
    intel = bundle or {}
    return jsonify({
        "status": "ok",
        "model_ready": bundle is not None,
        "threat_domains": len(intel.get("threat_domains", ())),
        "trusted_domains": len(intel.get("trusted_domains", ())),
    })


if __name__ == "__main__":
    app.run(debug=True)
