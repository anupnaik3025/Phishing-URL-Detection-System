"""Flask interface for URL threat analysis, link-error diagnostics, and ML classification."""
from pathlib import Path
import json
import os
import joblib
from flask import Flask, render_template, request, jsonify
from inbuilt_ai import build_inbuilt_bundle
from url_analyzer import analyze_url

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "models" / "phishing_model.joblib"
METRICS_PATH = ROOT / "reports" / "metrics.json"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024


def load_bundle():
    """Load pre-trained model bundle, or build the inbuilt AI automatically if missing/incompatible."""
    if MODEL_PATH.exists():
        try:
            loaded = joblib.load(MODEL_PATH)
            if isinstance(loaded, dict) and "model" in loaded:
                return loaded
        except Exception:
            pass
    return build_inbuilt_bundle()


def load_engine_stats(loaded_bundle):
    intel = loaded_bundle or {}
    stats = {
        "model_name": intel.get("model_name", "Inbuilt AI"),
        "feature_count": len(intel.get("feature_columns", ())),
        "threat_domains": len(intel.get("threat_domains", ())),
        "trusted_domains": len(intel.get("trusted_domains", ())),
        "accuracy_pct": None,
        "precision_pct": None,
    }
    if intel.get("source") != "inbuilt" and METRICS_PATH.exists():
        try:
            metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
            selected = metrics.get("selected_model") or stats["model_name"]
            comp = metrics.get("model_comparison_multi_source") or metrics.get("model_comparison") or {}
            model_metrics = comp.get(selected, {})
            if model_metrics.get("accuracy") is not None:
                stats["accuracy_pct"] = round(model_metrics["accuracy"] * 100, 1)
            if model_metrics.get("precision") is not None:
                stats["precision_pct"] = round(model_metrics["precision"] * 100, 1)
        except (OSError, ValueError, TypeError):
            pass
    return stats


bundle = load_bundle()
engine_stats = load_engine_stats(bundle)


def validate_url(value):
    value = (value or "").strip()
    if not value:
        return None, "Please enter a URL."
    if len(value) > 2048:
        return None, "URL is too long (maximum 2,048 characters)."
    return value, None


def predict_url(url, live_check=False):
    return analyze_url(url, bundle, live_check=live_check)


@app.route("/", methods=["GET", "POST"])
def index():
    result, error, submitted = None, None, ""
    live_check = False
    if request.method == "POST":
        live_check = request.form.get("live_check") == "1"
        submitted, error = validate_url(request.form.get("url"))
        if not error:
            try:
                result = predict_url(submitted, live_check=live_check)
            except RuntimeError as exc:
                error = str(exc)
    return render_template(
        "index.html",
        result=result,
        error=error,
        submitted=submitted or "",
        live_check=live_check,
        model_ready=bundle is not None,
        stats=engine_stats,
    )


@app.post("/api/predict")
def api_predict():
    payload = request.get_json(silent=True) or {}
    url, error = validate_url(payload.get("url"))
    if error:
        return jsonify({"error": error}), 400
    live_check = bool(payload.get("live_check", False))
    try:
        return jsonify({"url": url, **predict_url(url, live_check=live_check)})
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
    port = int(os.environ.get("PORT", 5000))
    host = "0.0.0.0" if "PORT" in os.environ else "127.0.0.1"
    app.run(host=host, port=port, debug=("PORT" not in os.environ))
