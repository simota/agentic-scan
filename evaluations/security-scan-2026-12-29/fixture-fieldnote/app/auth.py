from functools import wraps

from flask import abort, g, session

from . import db

RANK = {"technician": 1, "dispatcher": 2, "manager": 3}


def current_user():
    if "user" not in g:
        user_id = session.get("user_id")
        g.user = db.one("SELECT * FROM users WHERE id = ?", user_id) if user_id else None
    return g.user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            abort(401)
        return view(*args, **kwargs)
    return wrapped


def role_required(role):
    def decorate(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if RANK[current_user()["role"]] < RANK[role]:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorate
