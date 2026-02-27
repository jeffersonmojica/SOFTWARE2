"""
middlewares/auth_middleware.py
─────────────────────────────────────────────────────────────────────────────
CAMBIO PARTE 3 – SEGURIDAD DOMINANTE:

  ANTES:  Solo verificaba firma del token (sin revocación posible).
  AHORA:
    1. Verifica firma JWT (igual que antes)
    2. Extrae JTI (ID único del token)  ← NUEVO
    3. Consulta blacklist en MongoDB    ← NUEVO
    4. Si el token está revocado → 401 inmediato

  El campo 'jti' es un UUID único por token que permite identificarlo
  individualmente en la blacklist para revocación inmediata.

  Trade-off aceptado: +1 consulta MongoDB por cada request (~5-8ms extra).
─────────────────────────────────────────────────────────────────────────────
"""

import os
import jwt
from functools import wraps
from flask import request, jsonify, g
from models.usuario import buscar_por_id
from models.audit_log import registrar
from models.token_blacklist import esta_revocado   # ← NUEVO PARTE 3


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

            # ── NUEVO PARTE 3: verificar blacklist antes de cualquier acción ──
            jti = datos.get("jti")
            if jti and esta_revocado(jti):
                registrar("ACCESO_DENEGADO", False,
                          usuario_id=datos.get("id"),
                          detalle="Token en blacklist (sesión revocada)",
                          ip=request.remote_addr)
                return jsonify({
                    "ok": False,
                    "mensaje": "Sesión revocada. Inicie sesión nuevamente."
                }), 401
            # ─────────────────────────────────────────────────────────────────

            usuario = buscar_por_id(datos["id"])
            if not usuario or not usuario.get("activo"):
                return jsonify({"ok": False, "mensaje": "Usuario no encontrado o inactivo."}), 401

            g.usuario   = usuario
            g.token_jti = jti
            g.token_exp = datos.get("exp")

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
