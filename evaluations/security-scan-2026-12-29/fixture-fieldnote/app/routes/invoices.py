from flask import Blueprint, abort, jsonify, render_template, request

from .. import db
from ..auth import current_user, login_required, role_required
from ..services import billing

bp = Blueprint("invoices", __name__)


@bp.get("/invoices")
@login_required
def index():
    invoices = db.many("SELECT * FROM invoices WHERE company_id = ? ORDER BY id DESC LIMIT 100",
                       current_user()["company_id"])
    return render_template("invoices.html", invoices=invoices)


@bp.get("/api/invoices/<int:invoice_id>")
@login_required
def show(invoice_id):
    invoice = db.one("SELECT * FROM invoices WHERE id = ?", invoice_id)
    if invoice is None:
        abort(404)
    return jsonify(dict(invoice))


@bp.post("/orders/<int:order_id>/invoice")
@role_required("manager")
def issue(order_id):
    order = db.one("SELECT * FROM work_orders WHERE id = ? AND company_id = ?",
                   order_id, current_user()["company_id"])
    if order is None:
        abort(404)
    if order["status"] != "done":
        abort(409)
    invoice_id = billing.issue(order, request.get_json()["lines"])
    return jsonify(id=invoice_id), 201


@bp.post("/invoices/<int:invoice_id>/void")
@login_required
def void(invoice_id):
    invoice = db.one("SELECT * FROM invoices WHERE id = ? AND company_id = ?",
                     invoice_id, current_user()["company_id"])
    if invoice is None:
        abort(404)
    db.run("UPDATE invoices SET status = 'void' WHERE id = ?", invoice_id)
    return jsonify(ok=True)
