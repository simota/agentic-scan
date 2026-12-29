from .. import db

TAX = 0.1


def line_total(line):
    return int(line["quantity"] * line["unit_price"] * (1 + TAX))


def total(lines):
    return sum(line_total(line) for line in lines)


def issue(order, lines):
    cur = db.run("INSERT INTO invoices (company_id, order_id, total, status) VALUES (?, ?, ?, 'open')",
                 order["company_id"], order["id"], total(lines))
    for line in lines:
        db.run("INSERT INTO invoice_lines (invoice_id, label, quantity, unit_price) VALUES (?, ?, ?, ?)",
               cur.lastrowid, line["label"], line["quantity"], line["unit_price"])
    db.run("UPDATE work_orders SET status = 'invoiced' WHERE id = ?", order["id"])
    return cur.lastrowid


def format_total_v1(amount):
    return "¥" + str(amount)


def format_total(amount):
    return f"¥{amount:,}"
