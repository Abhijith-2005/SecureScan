import os
from flask import Flask, jsonify
from flask_cors import CORS
from backend.config import Config
from backend.database import init_db
from backend.routes.auth_routes import auth_bp
from backend.routes.scan_routes import scan_bp
from backend.services.zap_service import ZapScannerService, ZapServiceError


def create_app(config: Config = Config()) -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = config.secret_key
    app.config["SQLITE_DB_PATH"] = config.sqlite_db_path
    app.config["ZAP_BASE_URL"] = config.zap_base_url
    app.config["ZAP_API_KEY"] = config.zap_api_key
    app.config["ZAP_TIMEOUT_SECONDS"] = config.zap_timeout_seconds
    app.config["TOKEN_MAX_AGE_SECONDS"] = config.token_max_age_seconds

    CORS(
        app,
        resources={r"/api/*": {"origins": config.allowed_origin}},
        supports_credentials=True,
    )

    init_db(config.sqlite_db_path)

    app.register_blueprint(auth_bp)
    app.register_blueprint(scan_bp)

    @app.get("/api/health")
    def health():
        zap_status = "unconfigured"
        if config.zap_api_key:
            try:
                version = ZapScannerService(
                    config.zap_base_url,
                    config.zap_api_key,
                    config.zap_timeout_seconds,
                ).check_health()
                zap_status = f"connected (ZAP {version})"
            except ZapServiceError:
                zap_status = "unreachable"
        return jsonify({"status": "ok", "zap": zap_status}), 200

    return app


if __name__ == "__main__":
    application = create_app()
    port = int(os.environ.get("PORT", "5000"))
    application.run(host="0.0.0.0", port=port)
