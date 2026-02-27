"""
models/audit_log.py
─────────────────────────────────────────────────────────────────────────────
Log de auditoría inmutable: registra TODAS las operaciones del sistema.
Decisión de seguridad: los logs no se pueden borrar ni editar desde la API.
─────────────────────────────────────────────────────────────────────────────
"""

from datetime import datetime, timezone
from bson import ObjectId
from utils.database import get_collection

ACCIONES_VALIDAS = {
    "LOGIN", "LOGOUT", "REGISTRO_USUARIO",
    "CREAR_TRANSACCION", "CONSULTA_RESUMEN",
    "ACCESO_DENEGADO", "ERROR_VALIDACION"
}


def _col():
    col = get_collection("audit_logs")
    col.create_index([("accion", 1), ("timestamp", -1)], background=True)
    col.create_index([("usuario_id", 1), ("timestamp", -1)], background=True)
    return col


def registrar(accion: str, exitoso: bool, usuario_id: str = None,
              detalle: str = "", ip: str = "unknown", metadata: dict = None):
    """Persiste un evento de auditoría. No lanza excepción para no interrumpir el flujo."""
    try:
        doc = {
            "accion":     accion if accion in ACCIONES_VALIDAS else "ERROR_VALIDACION",
            "exitoso":    exitoso,
            "usuario_id": ObjectId(usuario_id) if usuario_id else None,
            "detalle":    detalle[:500],
            "ip":         ip,
            "metadata":   metadata or {},
            "timestamp":  datetime.now(timezone.utc)
        }
        _col().insert_one(doc)
    except Exception as e:
        print(f"[AUDIT ERROR] No se pudo registrar log: {e}")
