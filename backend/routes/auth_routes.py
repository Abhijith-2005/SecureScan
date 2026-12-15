import uuid
from datetime import datetime, timezone
from flask import Blueprint, current_app, g, jsonify, request
from backend.repositories import SecurityRepository
from backend.services.auth_service import (
    create_access_token,
    hash_password,
    require_auth,
    verify_password,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


def _serialize_user(user: dict) -> dict:
    return {
        "id": user["id"],
        "fullName": user["full_name"],
        "email": user["email"],
        "organization": user["organization"],
        "role": user["role"],
        "createdAt": user["created_at"],
    }


@auth_bp.post("/register")
def register():
    body = request.get_json(silent=True) or {}
    full_name = str(body.get("fullName", "")).strip()
    email = str(body.get("email", "")).strip().lower()
    organization = str(body.get("organization", "")).strip() or "Security Team"
    password = str(body.get("password", ""))

    if not full_name or not email or len(password) < 8:
        return (
            jsonify(
                {
                    "error": "Full name, valid email, and password (min 8 chars) are required."
                }
            ),
            400,
        )

    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    if repo.get_user_by_email(email):
        return jsonify({"error": "An account with this email already exists."}), 409

    user_record = {
        "id": f"usr_{uuid.uuid4().hex[:12]}",
        "full_name": full_name,
        "email": email,
        "organization": organization,
        "role": "Security Analyst",
        "password_hash": hash_password(password),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    repo.create_user(user_record)
    token = create_access_token(user_record["id"], email)
    return jsonify({"user": _serialize_user(user_record), "token": token}), 201


@auth_bp.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))

    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    user = repo.get_user_by_email(email)
    if not user or not verify_password(password, user["password_hash"]):
        return jsonify({"error": "Invalid email or password."}), 401

    token = create_access_token(user["id"], user["email"])
    return jsonify({"user": _serialize_user(user), "token": token}), 200


@auth_bp.get("/me")
@require_auth
def current_user():
    repo = SecurityRepository(current_app.config["SQLITE_DB_PATH"])
    user = repo.get_user_by_id(g.current_user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404
    return jsonify({"user": _serialize_user(user)}), 200
