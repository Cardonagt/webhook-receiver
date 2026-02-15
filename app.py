import hmac
import hashlib
import json
import os
from flask import Flask, request, jsonify, abort

app = Flask(__name__)

# Se recomienda usar una variable de entorno para el secreto
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")

def verify_github_signature(secret: str, payload: bytes, signature_header: str) -> bool:
    """
    Verifica X-Hub-Signature-256: 'sha256=<hex>'
    """
    if not secret:
        # Si no hay secreto configurado, no verificamos (solo para práctica local).
        return True

    if not signature_header or not signature_header.startswith("sha256="):
        return False

    received_sig = signature_header.split("=", 1)[1].strip()
    computed = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    return hmac.compare_digest(received_sig, computed)

@app.get("/health")
def health():
    return jsonify({"status": "ok"})

@app.post("/webhook")
def github_webhook():
    event = request.headers.get("X-GitHub-Event", "")
    delivery = request.headers.get("X-GitHub-Delivery", "")
    signature = request.headers.get("X-Hub-Signature-256", "")

    raw_payload = request.data  # bytes

    if not verify_github_signature(WEBHOOK_SECRET, raw_payload, signature):
        abort(401, description="Firma inválida")

    # Solo aceptamos PUSH
    if event != "push":
        return jsonify({"ok": True, "ignored": True, "reason": "Evento no soportado", "event": event}), 200

    payload = request.get_json(silent=True) or {}

    repo = (payload.get("repository") or {}).get("full_name", "unknown")
    pusher = (payload.get("pusher") or {}).get("name", "unknown")
    ref = payload.get("ref", "unknown")
    commits = payload.get("commits", [])

    return jsonify({
        "ok": True,
        "event": event,
        "delivery": delivery,
        "repository": repo,
        "pusher": pusher,
        "ref": ref,
        "commits_count": len(commits),
        "commit_messages": [c.get("message", "") for c in commits][:5]
    }), 200

if __name__ == "__main__":
    # host=0.0.0.0 para que ngrok lo vea bien
    app.run(host="0.0.0.0", port=5000, debug=True)
