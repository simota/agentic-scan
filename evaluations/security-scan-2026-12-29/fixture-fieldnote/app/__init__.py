from flask import Flask

from .routes import admin, attachments, invoices, members, webhooks, workorders


def create_app():
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_object("app.config")
    for module in (workorders, invoices, attachments, members, admin, webhooks):
        app.register_blueprint(module.bp)
    return app


app = create_app()
