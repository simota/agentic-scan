import hashlib
import hmac

from flask import Blueprint, abort, current_app, jsonify, request

from .. import db

bp = Blueprint("webhooks", __name__)


@bp.post("/webhooks/payment")
def payment():
    secret = current_app.config["WEBHOOK_SECRET"]
    if secret:
        expected = hmac.new(secret.encode(), request.get_data(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, request.headers.get("X-Signature", "")):
            abort(401)
    event = request.get_json()
    db.run("INSERT INTO payments (invoice_id, amount, event_id) VALUES (?, ?, ?)",
           event["invoice_id"], event["amount"], event["id"])
    db.run("UPDATE invoices SET status = 'paid' WHERE id = ?", event["invoice_id"])
    return jsonify(ok=True)
