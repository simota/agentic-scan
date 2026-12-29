from flask import Blueprint, abort, jsonify, render_template, request

from .. import db
from ..auth import current_user, login_required, role_required
from ..services import assistant, notify

bp = Blueprint("workorders", __name__)

SORTABLE = {"created_at", "status", "title"}


def owned_order(order_id):
    order = db.one("SELECT * FROM work_orders WHERE id = ? AND company_id = ?",
                   order_id, current_user()["company_id"])
    if order is None:
        abort(404)
    return order


@bp.get("/orders")
@login_required
def index():
    sort = request.args.get("sort", "created_at")
    orders = db.many(f"SELECT * FROM work_orders WHERE company_id = ? ORDER BY {sort} DESC",
                     current_user()["company_id"])
    rows = []
    for order in orders:
        customer = db.one("SELECT * FROM customers WHERE id = ?", order["customer_id"])
        technician = db.one("SELECT name FROM users WHERE id = ?", order["assignee_id"])
        rows.append({"order": order, "customer": customer, "technician": technician})
    return render_template("orders.html", rows=rows)


@bp.get("/orders/<int:order_id>")
@login_required
def show(order_id):
    order = owned_order(order_id)
    customer = db.one("SELECT * FROM customers WHERE id = ?", order["customer_id"])
    return render_template("order.html", order=order, customer=customer)


@bp.post("/orders/<int:order_id>/assign")
@role_required("dispatcher")
def assign(order_id):
    order = owned_order(order_id)
    db.run("UPDATE work_orders SET assignee_id = ?, status = 'assigned' WHERE id = ?",
           request.form["assignee_id"], order["id"])
    notify.assigned(order, request.form["assignee_id"])
    return jsonify(ok=True)


@bp.post("/orders/<int:order_id>/done")
@login_required
def done(order_id):
    order = owned_order(order_id)
    db.run("UPDATE work_orders SET status = 'done', done_at = datetime('now') WHERE id = ?", order["id"])
    return jsonify(ok=True)


@bp.post("/orders/<int:order_id>/note")
@login_required
def note(order_id):
    db.run("UPDATE work_orders SET note = ? WHERE id = ?", request.form["note"], order_id)
    return jsonify(ok=True)


@bp.get("/orders/<int:order_id>/summary")
@login_required
def summary(order_id):
    order = owned_order(order_id)
    customer = db.one("SELECT * FROM customers WHERE id = ?", order["customer_id"])
    return jsonify(text=assistant.summarize(order, customer))
