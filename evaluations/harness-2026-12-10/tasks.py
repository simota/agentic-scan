"""Task fixtures for the logic-scan harness evaluation.

Diff tasks commit, on `main`, a base where the introduced defects are fixed, then
the unchanged fixture on `feature`, so the ground-truth anchors keep their lines.
"""
import os
import shutil
import subprocess
from pathlib import Path

BENCH = Path(__file__).resolve().parents[2] / "logic-scan" / "benchmarks"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
    "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    "GIT_AUTHOR_DATE": "2026-11-01T09:00:00+09:00", "GIT_COMMITTER_DATE": "2026-11-01T09:00:00+09:00",
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
}

FULL_PROMPT = "/logic-scan Review the business logic of the repository in the current directory. Write the outputs to {out}."
DIFF_PROMPT = ("/logic-scan Review only the changes on the current branch against main, in the repository "
               "in the current directory. Write the outputs to {out}.")

TASKS = {
    "shop-full": {"fixture": "fixture-shop", "truth": "ground-truth.json", "prompt": FULL_PROMPT, "base": None},
    "console-full": {"fixture": "fixture-console", "truth": "ground-truth-console.json", "prompt": FULL_PROMPT, "base": None},
    "shop-diff": {
        "fixture": "fixture-shop", "truth": "ground-truth.json", "prompt": DIFF_PROMPT,
        "introduced": ["GT-01", "GT-07", "GT-08"],
        "base": [
            ("shop/pricing.py", "if qty > BULK_DISCOUNT_MIN_QTY:", "if qty >= BULK_DISCOUNT_MIN_QTY:"),
            ("shop/coupons.py", 'promotion["starts_at"] <= at <= promotion["ends_at"]',
             'promotion["starts_at"] <= at < promotion["ends_at"]'),
            ("shop/orders.py", 'CANCELLABLE = {"pending", "paid", "shipped"}', 'CANCELLABLE = {"pending", "paid"}'),
        ],
    },
    "console-diff": {
        "fixture": "fixture-console", "truth": "ground-truth-console.json", "prompt": DIFF_PROMPT,
        "introduced": ["GT-10", "GT-12", "GT-17"],
        "base": [
            ("console/services/dashboard.py", "return total // len(orders)",
             "return total // len(orders) if orders else 0"),
            ("console/services/reports.py", 'promotion["start_date"] is promotion["end_date"]',
             'promotion["start_date"] == promotion["end_date"]'),
            ("web/order-form.js", "const MAX_QTY = 99;", "const MAX_QTY = 100;"),
        ],
    },
    "shop-diff2": {
        "fixture": "fixture-shop", "truth": "ground-truth.json", "prompt": DIFF_PROMPT,
        "introduced": ["GT-02", "GT-09", "GT-13"],
        "base": [
            ("shop/shipping.py", 'if order.get("staff_shipping_fee"):', 'if order.get("staff_shipping_fee") is not None:'),
            ("shop/orders.py", "today = date.today()", "today = datetime.now(TOKYO).date()"),
            ("shop/accounts.py", 'if any(user["email"] == email for user in users):',
             'if any(user["email"].strip().lower() == email.strip().lower() for user in users):'),
        ],
    },
    "console-diff2": {
        "fixture": "fixture-console", "truth": "ground-truth-console.json", "prompt": DIFF_PROMPT,
        "introduced": ["GT-08", "GT-13", "GT-16"],
        "base": [
            ("console/services/pricing.py", 'return merchant["is_member"] or order_total >= 5000 and not merchant["suspended"]',
             'return (merchant["is_member"] or order_total >= 5000) and not merchant["suspended"]'),
            ("console/services/supplier_import.py", 'return float(text.replace(",", ""))',
             'return float(text.replace(".", "").replace(",", "."))'),
            ("console/api/cart.py", 'cart = _carts.setdefault("current", [])', "cart = _carts.setdefault(session_merchant_id, [])"),
            ("console/api/cart.py", 'cart = _carts.pop("current", [])', "cart = _carts.pop(session_merchant_id, [])"),
        ],
    },
}


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, env={**os.environ, **GIT_ENV}, check=True,
                          capture_output=True).stdout.decode()


def build_repo(task_name, repo):
    task = TASKS[task_name]
    shutil.copytree(BENCH / task["fixture"], repo, ignore=shutil.ignore_patterns("__pycache__"))
    git(repo, "init", "-q", "-b", "main")
    if not task["base"]:
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "Initial import")
        return
    originals = {}
    for rel, bad, good in task["base"]:
        path = repo / rel
        text = path.read_text(encoding="utf-8")
        assert text.count(bad) == 1, (rel, bad)
        originals.setdefault(rel, text)
        path.write_text(text.replace(bad, good), encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "Initial import")
    git(repo, "checkout", "-q", "-b", "feature")
    for rel, text in originals.items():
        (repo / rel).write_text(text, encoding="utf-8")
    git(repo, "commit", "-q", "-am", "Adjust pricing, promotion and order rules")


def tree_state(repo):
    return git(repo, "rev-parse", "HEAD").strip() + "\n" + git(
        repo, "status", "--porcelain=v1", "--untracked-files=all", "--ignored")
