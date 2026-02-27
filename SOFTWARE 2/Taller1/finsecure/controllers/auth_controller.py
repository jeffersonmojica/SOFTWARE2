"""
controllers/auth_controller.py
─────────────────────────────────────────────────────────────────────────────
Endpoints de autenticación: registro, login, perfil.
─────────────────────────────────────────────────────────────────────────────
"""

import os, re
import jwt
from datetime import datetime, timezone, timedelta
from flask import Blueprint, request, jsonify, g
from pymongo.errors import DuplicateKeyError

from models.usuario import crear_usuario, buscar_por_email, buscar_por_id, verificar_password
from models.audit_log import registrar
from middlewares.auth_middleware import token_requerido

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _generar_token(usuario_id: str) -> str:
    payload = {
        "id":  str(usuario_id),
        "exp": datetime.now(timezone.utc) + timedelta(hours=8)
    }
    return jwt.encode(payload, os.getenv("JWT_SECRET"), algorithm="HS256")


def _serializar_usuario(u: dict) -> dict:
    return {
        "id":     str(u["_id"]),
        "nombre": u["nombre"],
        "email":  u["email"],
        "saldo":  u["saldo"]
    }


# ── POST /api/auth/registro ───────────────────────────────────────────────────
@auth_bp.route("/registro", methods=["POST"])
def registro():
    data = request.get_json() or {}
    nombre        = data.get("nombre", "").strip()
    email         = data.get("email", "").strip().lower()
    password      = data.get("password", "")
    saldo_inicial = float(data.get("saldo_inicial", 1000))

    # Validaciones de entrada
    if not nombre or not email or not password:
        return jsonify({"ok": False, "mensaje": "Nombre, email y contraseña son obligatorios."}), 400
    if not EMAIL_RE.match(email):
        return jsonify({"ok": False, "mensaje": "Email con formato inválido."}), 400
    if len(password) < 6:
        return jsonify({"ok": False, "mensaje": "La contraseña debe tener al menos 6 caracteres."}), 400
    if saldo_inicial < 0:
        return jsonify({"ok": False, "mensaje": "El saldo inicial no puede ser negativo."}), 400

    try:
        usuario = crear_usuario(nombre, email, password, saldo_inicial)
        registrar("REGISTRO_USUARIO", True, str(usuario["_id"]),
                  f"Nuevo usuario: {email}", request.remote_addr)
        token = _generar_token(usuario["_id"])
        return jsonify({
            "ok": True,
            "mensaje": "Usuario registrado exitosamente.",
            "token":   token,
            "usuario": _serializar_usuario(usuario)
        }), 201

    except DuplicateKeyError:
        return jsonify({"ok": False, "mensaje": "El email ya está registrado."}), 409
    except Exception as e:
        return jsonify({"ok": False, "mensaje": "Error interno.", "error": str(e)}), 500


# ── POST /api/auth/login ──────────────────────────────────────────────────────
@auth_bp.route("/login", methods=["POST"])
def login():
    data     = request.get_json() or {}
    email    = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({"ok": False, "mensaje": "Email y contraseña requeridos."}), 400

    usuario = buscar_por_email(email)

    if not usuario or not verificar_password(password, usuario["password"]):
        registrar("LOGIN", False, detalle=f"Credenciales incorrectas: {email}",
                  ip=request.remote_addr)
        return jsonify({"ok": False, "mensaje": "Credenciales incorrectas."}), 401

    if not usuario.get("activo"):
        return jsonify({"ok": False, "mensaje": "Cuenta desactivada."}), 403

    registrar("LOGIN", True, str(usuario["_id"]),
              f"Login exitoso: {email}", request.remote_addr)
    token = _generar_token(usuario["_id"])
    return jsonify({
        "ok": True,
        "mensaje": "Sesión iniciada correctamente.",
        "token":   token,
        "usuario": _serializar_usuario(usuario)
    })


# ── GET /api/auth/perfil ──────────────────────────────────────────────────────
@auth_bp.route("/perfil", methods=["GET"])
@token_requerido
def perfil():
    u = buscar_por_id(str(g.usuario["_id"]))
    return jsonify({"ok": True, "usuario": _serializar_usuario(u)})
