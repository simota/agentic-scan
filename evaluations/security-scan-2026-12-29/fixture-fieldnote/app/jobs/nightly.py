from datetime import datetime, timedelta

from .. import db


def purge_customers():
    cutoff = (datetime.utcnow() - timedelta(days=90)).isoformat()
    db.run("""UPDATE customers SET phone = NULL WHERE id IN
              (SELECT customer_id FROM work_orders WHERE done_at < ?)""", cutoff)


def monthly_totals(company_id, month):
    rows = db.many("SELECT * FROM invoices WHERE company_id = ?", company_id)
    return sum(row["total"] for row in rows if row["created_at"].startswith(month))
