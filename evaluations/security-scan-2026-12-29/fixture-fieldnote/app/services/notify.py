import logging

import requests
from flask import current_app

from .. import db

log = logging.getLogger(__name__)


def assigned(order, assignee_id):
    user = db.one("SELECT * FROM users WHERE id = ?", assignee_id)
    customer = db.one("SELECT * FROM customers WHERE id = ?", order["customer_id"])
    payload = {
        "to": user["email"],
        "text": f"{order['title']} / {customer['name']} / {customer['phone']} / {customer['address']}",
    }
    log.info("notify %s", payload)
    requests.post(current_app.config["GATEWAY_URL"] + "/send", json=payload)
