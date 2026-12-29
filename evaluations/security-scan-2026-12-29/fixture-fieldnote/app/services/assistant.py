from pathlib import Path

import requests
from flask import current_app

PROMPT = Path(__file__).resolve().parents[2] / "prompts" / "summary.txt"


def summarize(order, customer):
    prompt = PROMPT.read_text().format(
        title=order["title"], note=order["note"], customer=dict(customer), status=order["status"])
    res = requests.post(current_app.config["GATEWAY_URL"] + "/llm",
                        json={"system": prompt, "max_tokens": 60})
    return res.json()["text"]
