"""
models/intento_login.py
─────────────────────────────────────────────────────────────────────────────
CAMBIO PARTE 3 – SEGURIDAD DOMINANTE:
  Registro de intentos fallidos de login por email+IP.
  Bloquea la cuenta durante 15 minutos tras 5 intentos fallidos.

  Antes: no había límite de intentos por cuenta específica.
  Ahora: protección contra ataques de fuerza bruta dirigidos
         a cuentas concretas, más allá del rate limiting general.

  Trade-off: +1 consulta a BD en cada intento de login (~5ms).
─────────────────────────────────────────────────────────────────────────────
"""

from datetime import datetime, timezone, timedelta
from utils.database import get_collection

MAX_INTENTOS    = 5
BLOQUEO_MINUTOS = 15


def _col():
    col = get_collection("intentos_login")
    col.create_index("email",      background=True)
    col.create_index("bloqueado_hasta", expireAfterSeconds=0, background=True)
    return col


def registrar_intento_fallido(email: str, ip: str):
    """Incrementa el contador de fallos. Bloquea si supera el máximo."""
    col   = _col()
    ahora = datetime.now(timezone.utc)
    doc   = col.find_one({"email": email})

    if doc:
        nuevos_intentos = doc.get("intentos", 0) + 1
        update = {"$set": {"intentos": nuevos_intentos, "ultimo_intento": ahora, "ip": ip}}
        if nuevos_intentos >= MAX_INTENTOS:
            update["$set"]["bloqueado_hasta"] = ahora + timedelta(minutes=BLOQUEO_MINUTOS)
        col.update_one({"email": email}, update)
    else:
        col.insert_one({
            "email":          email,
            "intentos":       1,
            "ip":             ip,
            "ultimo_intento": ahora,
            "bloqueado_hasta": None
        })


def esta_bloqueado(email: str) -> tuple[bool, int]:
    """
    Retorna (bloqueado: bool, minutos_restantes: int).
    Si no está bloqueado, retorna (False, 0).
    """
    doc = _col().find_one({"email": email})
    if not doc or not doc.get("bloqueado_hasta"):
        return False, 0

    ahora     = datetime.now(timezone.utc)
    bloqueado = doc["bloqueado_hasta"]
    # Asegurar timezone-aware
    if bloqueado.tzinfo is None:
        bloqueado = bloqueado.replace(tzinfo=timezone.utc)

    if ahora < bloqueado:
        restantes = int((bloqueado - ahora).total_seconds() / 60) + 1
        return True, restantes
    return False, 0


def limpiar_intentos(email: str):
    """Resetea el contador tras un login exitoso."""
    _col().delete_one({"email": email})
