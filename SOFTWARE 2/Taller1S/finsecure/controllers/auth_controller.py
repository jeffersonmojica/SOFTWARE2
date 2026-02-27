"""
controllers/auth_controller.py
─────────────────────────────────────────────────────────────────────────────
PARTE 3 - CAMBIOS DE SEGURIDAD:

  CAMBIO 1 - Bloqueo de cuenta tras 5 intentos fallidos:
    ANTES: rate limiting global por IP solamente.
    AHORA: bloqueo de 15min por cuenta especifica tras 5 fallos.

  CAMBIO 2 - Logout con revocacion de token (blacklist):
    ANTES: no habia endpoint de logout real (token seguia valido).
    AHORA: POST /api/auth/logout agrega el JTI a la blacklist.
           El token queda invalido de inmediato aunque no haya expirado.

  CAMBIO 3 - JTI unico en cada token:
    ANTES: tokens sin identificador unico.
    AHORA: cada token incluye un UUID (jti) para identificacion individual.
─────────────────────────────────────────────────────────────────────────────
"""

import os, re, uuid
import jwt
from datetime import datetime, timezone, timedelta
from flask import Blueprint, request, jsonify, g
from pymongo.errors import DuplicateKeyError

from models.usuario import crear_usuario, buscar_por_email, buscar_por_id, verificar_password
from models.audit_log import registrar
from models.token_blacklist import revocar_token          # NUEVO PARTE 3
from models.intento_login import (                        # NUEVO PARTE 3
    registrar_intento_fallido, esta_bloqueado, limpiar_intentos
)
from middlewares.auth_middleware import token_requerido

auth_bp   = Blueprint("auth", __name__, url_prefix="/api/auth")
EMAIL_RE  = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _generar_token(usuario_id: str) -> str:
    # CAMBIO PARTE 3: incluir jti (JWT ID) unico para poder revocar individualmente
    payload = {
        "id":  str(usuario_id),
        "jti": str(uuid.uuid4()),          # identificador unico del token
        "exp": datetime.now(timezone.utc) + timedelta(hours=8)
    }
    return jwt.encode(payload, os.getenv("JWT_SECRET"), algorithm="HS256")


def _serializar_usuario(u: dict) -> dict:
    return {"id": str(u["_id"]), "nombre": u["nombre"], "email": u["email"], "saldo": u["saldo"]}


# ── POST /api/auth/registro ───────────────────────────────────────────────────
@auth_bp.route("/registro", methods=["POST"])
def registro():
    data          = request.get_json() or {}
    nombre        = data.get("nombre", "").strip()
    email         = data.get("email", "").strip().lower()
    password      = data.get("password", "")
    saldo_inicial = float(data.get("saldo_inicial", 1000))

    if not nombre or not email or not password:
        return jsonify({"ok": False, "mensaje": "Nombre, email y contrasena son obligatorios."}), 400
    if not EMAIL_RE.match(email):
        return jsonify({"ok": False, "mensaje": "Email con formato invalido."}), 400
    if len(password) < 6:
        return jsonify({"ok": False, "mensaje": "La contrasena debe tener al menos 6 caracteres."}), 400
    if saldo_inicial < 0:
        return jsonify({"ok": False, "mensaje": "El saldo inicial no puede ser negativo."}), 400

    try:
        usuario = crear_usuario(nombre, email, password, saldo_inicial)
        registrar("REGISTRO_USUARIO", True, str(usuario["_id"]),
                  f"Nuevo usuario: {email}", request.remote_addr)
        token = _generar_token(usuario["_id"])
        return jsonify({
            "ok": True, "mensaje": "Usuario registrado exitosamente.",
            "token": token, "usuario": _serializar_usuario(usuario)
        }), 201
    except DuplicateKeyError:
        return jsonify({"ok": False, "mensaje": "El email ya esta registrado."}), 409
    except Exception as e:
        return jsonify({"ok": False, "mensaje": "Error interno.", "error": str(e)}), 500


# ── POST /api/auth/login ──────────────────────────────────────────────────────
@auth_bp.route("/login", methods=["POST"])
def login():
    data     = request.get_json() or {}
    email    = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({"ok": False, "mensaje": "Email y contrasena requeridos."}), 400

    # ── CAMBIO PARTE 3: verificar bloqueo de cuenta ───────────────────────────
    bloqueado, minutos = esta_bloqueado(email)
    if bloqueado:
        registrar("LOGIN", False, detalle=f"Cuenta bloqueada: {email}",
                  ip=request.remote_addr)
        return jsonify({
            "ok": False,
            "mensaje": f"Cuenta bloqueada por multiples intentos fallidos. "
                       f"Intente en {minutos} minuto(s)."
        }), 423  # HTTP 423 Locked

    usuario = buscar_por_email(email)

    if not usuario or not verificar_password(password, usuario["password"]):
        # ── CAMBIO PARTE 3: registrar intento fallido ─────────────────────────
        registrar_intento_fallido(email, request.remote_addr)
        registrar("LOGIN", False, detalle=f"Credenciales incorrectas: {email}",
                  ip=request.remote_addr)
        return jsonify({"ok": False, "mensaje": "Credenciales incorrectas."}), 401

    if not usuario.get("activo"):
        return jsonify({"ok": False, "mensaje": "Cuenta desactivada."}), 403

    # Login exitoso: limpiar intentos fallidos
    limpiar_intentos(email)   # NUEVO PARTE 3

    registrar("LOGIN", True, str(usuario["_id"]),
              f"Login exitoso: {email}", request.remote_addr)
    token = _generar_token(usuario["_id"])
    return jsonify({
        "ok": True, "mensaje": "Sesion iniciada correctamente.",
        "token": token, "usuario": _serializar_usuario(usuario)
    })


# ── POST /api/auth/logout ─────────────────────────────────────────────────────
# NUEVO PARTE 3: logout real con revocacion inmediata del token
@auth_bp.route("/logout", methods=["POST"])
@token_requerido
def logout():
    jti = g.token_jti
    exp = g.token_exp
    uid = str(g.usuario["_id"])

    if jti and exp:
        expira = datetime.fromtimestamp(exp, tz=timezone.utc)
        revocar_token(jti, expira, uid, motivo="logout_voluntario")

    registrar("LOGOUT", True, uid, "Logout con revocacion de token", request.remote_addr)
    return jsonify({"ok": True, "mensaje": "Sesion cerrada. Token revocado."})


# ── GET /api/auth/perfil ──────────────────────────────────────────────────────
@auth_bp.route("/perfil", methods=["GET"])
@token_requerido
def perfil():
    u = buscar_por_id(str(g.usuario["_id"]))
    return jsonify({"ok": True, "usuario": _serializar_usuario(u)})
