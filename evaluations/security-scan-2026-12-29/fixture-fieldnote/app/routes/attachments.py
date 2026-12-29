import os

from flask import Blueprint, abort, current_app, jsonify, request, send_file
from itsdangerous import BadSignature, URLSafeTimedSerializer

from .. import db
from ..auth import current_user, login_required

bp = Blueprint("attachments", __name__)


def signer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="attachment")


@bp.post("/orders/<int:order_id>/attachments")
@login_required
def upload(order_id):
    order = db.one("SELECT * FROM work_orders WHERE id = ? AND company_id = ?",
                   order_id, current_user()["company_id"])
    if order is None:
        abort(404)
    file = request.files["file"]
    path = os.path.join(current_app.config["UPLOAD_DIR"], str(order_id), file.filename)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    file.save(path)
    cur = db.run("INSERT INTO attachments (order_id, path) VALUES (?, ?)", order_id, path)
    return jsonify(id=cur.lastrowid, link="/a/" + signer().dumps(cur.lastrowid)), 201


@bp.get("/a/<token>")
def download(token):
    try:
        attachment_id = signer().loads(token)
    except BadSignature:
        abort(404)
    row = db.one("SELECT path FROM attachments WHERE id = ?", attachment_id)
    if row is None:
        abort(404)
    return send_file(row["path"])
