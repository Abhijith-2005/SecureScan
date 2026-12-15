from functools import wraps
from typing import Callable, Optional
from flask import current_app, g, jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash


def hash_password(raw_password: str) -> str:
    return generate_password_hash(raw_password, method="pbkdf2:sha256")


def verify_password(raw_password: str, password_hash: str) -> bool:
    return check_password_hash(password_hash, raw_password)


def create_access_token(user_id: str, email: str) -> str:
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"])
    return serializer.dumps({"sub": user_id, "email": email}, salt="securescan-auth")


def decode_access_token(token: str) -> Optional[dict]:
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"])
    try:
        return serializer.loads(
            token,
            salt="securescan-auth",
            max_age=current_app.config["TOKEN_MAX_AGE_SECONDS"],
        )
    except (BadSignature, SignatureExpired):
        return None


def require_auth(fn: Callable) -> Callable:
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header."}), 401
        token = auth_header.removeprefix("Bearer ").strip()
        claims = decode_access_token(token)
        if not claims:
            return jsonify({"error": "Session token is invalid or expired."}), 401
        g.current_user_id = claims["sub"]
        g.current_user_email = claims["email"]
        return fn(*args, **kwargs)

    return wrapper
