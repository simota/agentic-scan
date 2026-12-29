import csv
import io

from flask import Blueprint, Response, abort, current_app

from .. import db
from ..auth import current_user, role_required

bp = Blueprint("admin", __name__)


@bp.get("/export/customers.csv")
@role_required("manager")
def customers():
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["name", "phone", "address"])
    for row in db.many("SELECT * FROM customers WHERE company_id = ?", current_user()["company_id"]):
        writer.writerow([row["name"], row["phone"], row["address"]])
    return Response(out.getvalue(), mimetype="text/csv")


@bp.get("/export/legacy.xml")
@role_required("manager")
def legacy_export():
    if not current_app.config["ENABLE_LEGACY_EXPORT"]:
        abort(404)
    rows = db.many("SELECT * FROM work_orders WHERE company_id = ?", current_user()["company_id"])
    body = "".join(f"<order id='{row['id']}'>{row['title']}</order>" for row in rows)
    return Response(f"<orders>{body}</orders>", mimetype="application/xml")
