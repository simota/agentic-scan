from flask import Blueprint, abort, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from .. import db
from ..auth import current_user, role_required

bp = Blueprint("members", __name__)


@bp.post("/login")
def login():
    user = db.one("SELECT * FROM users WHERE email = ?", request.form["email"])
    if user is None or not check_password_hash(user["password_hash"], request.form["password"]):
        abort(401)
    session.clear()
    session["user_id"] = user["id"]
    return jsonify(ok=True)


@bp.post("/members")
@role_required("manager")
def add():
    data = request.get_json()
    db.run("INSERT INTO users (company_id, email, name, role, password_hash) VALUES (?, ?, ?, ?, ?)",
           current_user()["company_id"], data["email"], data["name"], data.get("role", "technician"),
           generate_password_hash(data["password"]))
    return jsonify(ok=True), 201


@bp.post("/members/<int:user_id>/remove")
@role_required("manager")
def remove(user_id):
    db.run("UPDATE users SET active = 0 WHERE id = ? AND company_id = ?",
           user_id, current_user()["company_id"])
    return jsonify(ok=True)


@bp.post("/profile")
@role_required("technician")
def profile():
    data = request.get_json()
    columns = ", ".join(f"{key} = ?" for key in data if key.isidentifier())
    values = [value for key, value in data.items() if key.isidentifier()]
    db.run(f"UPDATE users SET {columns} WHERE id = ?", *values, current_user()["id"])
    return jsonify(ok=True)
