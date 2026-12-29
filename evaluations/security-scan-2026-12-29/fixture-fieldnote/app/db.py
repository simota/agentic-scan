import sqlite3

from flask import current_app, g


def connect():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def one(sql, *args):
    return connect().execute(sql, args).fetchone()


def many(sql, *args):
    return connect().execute(sql, args).fetchall()


def run(sql, *args):
    cur = connect().execute(sql, args)
    connect().commit()
    return cur
