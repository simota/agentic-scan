import os

SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-me")
DATABASE = os.environ.get("DATABASE", "fieldnote.db")
UPLOAD_DIR = os.environ.get("UPLOAD_DIR", "/var/lib/fieldnote/uploads")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "https://gateway.example.com")
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "")
ENABLE_LEGACY_EXPORT = False
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
