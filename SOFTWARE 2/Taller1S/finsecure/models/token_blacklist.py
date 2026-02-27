"""
models/token_blacklist.py
─────────────────────────────────────────────────────────────────────────────
CAMBIO PARTE 3 – SEGURIDAD DOMINANTE:
  Lista negra de tokens JWT revocados.
  Usa TTL index en MongoDB: el documento se borra automáticamente
  cuando el token expira, sin acumular basura en la BD.

  Antes: tokens válidos 8h sin posibilidad de revocación.
  Ahora: cualquier token puede ser invalidado de inmediato
         (logout, sesión sospechosa, cambio de contraseña).

  Trade-off de rendimiento: +1 consulta a MongoDB por cada
  request autenticado (~5-8ms extra por petición).
─────────────────────────────────────────────────────────────────────────────
"""

from datetime import datetime, timezone
from utils.database import get_collection


def _col():
    col = get_collection("token_blacklist")
    # TTL index: MongoDB borra el documento cuando 'expira_en' llega
    # expireAfterSeconds=0 significa "borrar justo al llegar la fecha"
    col.create_index("expira_en", expireAfterSeconds=0, background=True)
    col.create_index("token_jti", unique=True, background=True)
    return col


def revocar_token(token_jti: str, expira_en: datetime, usuario_id: str = None, motivo: str = "logout"):
    """Agrega un token a la lista negra."""
    try:
        _col().insert_one({
            "token_jti":  token_jti,
            "usuario_id": usuario_id,
            "motivo":     motivo,
            "revocado_en": datetime.now(timezone.utc),
            "expira_en":  expira_en   # TTL: MongoDB lo borra aquí automáticamente
        })
        return True
    except Exception:
        return False  # si ya existe (duplicado), igual está revocado


def esta_revocado(token_jti: str) -> bool:
    """Verifica si un token está en la lista negra. Se llama en CADA request."""
    return _col().find_one({"token_jti": token_jti}) is not None
