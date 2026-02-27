"""
middlewares/auth_middleware.py
─────────────────────────────────────────────────────────────────────────────
Decorador de autenticación JWT.
  · Token expira en 8h (balance seguridad/usabilidad)
  · Se registra en audit_log cada acceso denegado
─────────────────────────────────────────────────────────────────────────────
"""

import os
import jwt
from functools import wraps
from flask import request, jsonify, g
from models.usuario import buscar_por_id
from models.audit_log import registrar


def token_requerido(f):
    @wraps(f)
    def decorador(*args, **kwargs):
        token = None
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]

        if not token:
            registrar("ACCESO_DENEGADO", False,
                      detalle="Token no provisto", ip=request.remote_addr)
            return jsonify({"ok": False, "mensaje": "Token de acceso requerido."}), 401

        try:
            datos = jwt.decode(token, os.getenv("JWT_SECRET"), algorithms=["HS256"])
            usuario = buscar_por_id(datos["id"])
            if not usuario or not usuario.get("activo"):
                return jsonify({"ok": False, "mensaje": "Usuario no encontrado o inactivo."}), 401

            g.usuario = usuario   # disponible en todos los controladores

        except jwt.ExpiredSignatureError:
            registrar("ACCESO_DENEGADO", False,
                      detalle="Token expirado", ip=request.remote_addr)
            return jsonify({"ok": False, "mensaje": "Token expirado. Inicie sesión nuevamente."}), 401
        except jwt.InvalidTokenError as e:
            registrar("ACCESO_DENEGADO", False,
                      detalle=f"Token inválido: {str(e)}", ip=request.remote_addr)
            return jsonify({"ok": False, "mensaje": "Token inválido."}), 401

        return f(*args, **kwargs)
    return decorador
