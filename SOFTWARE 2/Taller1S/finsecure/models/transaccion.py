"""
models/transaccion.py
─────────────────────────────────────────────────────────────────────────────
Modelo de Transacción financiera:
  · Comisión calculada según tipo (no configurable desde cliente → seguridad)
  · Hash de integridad almacenado para detectar manipulaciones
  · Índices compuestos para rendimiento en resúmenes y paginación
─────────────────────────────────────────────────────────────────────────────
"""

from datetime import datetime, timezone
from bson import ObjectId
from utils.database import get_collection

# ── Tipos de transacción con sus tasas de comisión ────────────────────────────
TIPOS = {
    "TRANSFERENCIA": {"label": "Transferencia", "comision": 0.015},
    "PAGO":          {"label": "Pago",          "comision": 0.010},
    "DEPOSITO":      {"label": "Depósito",       "comision": 0.005},
    "RETIRO":        {"label": "Retiro",         "comision": 0.020},
}


def _col():
    col = get_collection("transacciones")
    # Índices compuestos para rendimiento en consultas frecuentes
    col.create_index([("usuario_id", 1), ("timestamp", -1)], background=True)
    col.create_index([("tipo", 1)],                           background=True)
    col.create_index([("estado", 1)],                         background=True)
    return col


def calcular_comision(tipo: str, monto: float) -> float:
    """Calcula comisión según tipo. La tasa es definida por el servidor."""
    tasa = TIPOS[tipo]["comision"]
    return round(monto * tasa, 2)


def crear_transaccion(usuario_id: str, tipo: str, monto: float,
                      descripcion: str, saldo_antes: float,
                      saldo_despues: float, hash_integridad: str,
                      ip: str = "unknown") -> dict:
    col = _col()
    comision   = calcular_comision(tipo, monto)
    monto_total = round(monto + comision, 2)
    ts = datetime.now(timezone.utc)

    doc = {
        "usuario_id":     ObjectId(usuario_id),
        "tipo":           tipo,
        "tipo_label":     TIPOS[tipo]["label"],
        "monto":          round(monto, 2),
        "comision":       comision,
        "monto_total":    monto_total,
        "saldo_antes":    round(saldo_antes, 2),
        "saldo_despues":  round(saldo_despues, 2),
        "descripcion":    descripcion[:200] if descripcion else "",
        "estado":         "EXITOSA",
        "hash_integridad": hash_integridad,
        "ip":             ip,
        "timestamp":      ts.isoformat()
    }
    resultado = col.insert_one(doc)
    doc["_id"] = resultado.inserted_id
    return doc


def listar_por_usuario(usuario_id: str, limite: int = 20,
                        pagina: int = 1, tipo: str = None) -> dict:
    col    = _col()
    filtro = {"usuario_id": ObjectId(usuario_id)}
    if tipo and tipo in TIPOS:
        filtro["tipo"] = tipo

    total = col.count_documents(filtro)
    skip  = (pagina - 1) * limite

    docs = list(
        col.find(filtro)
           .sort("timestamp", -1)
           .skip(skip)
           .limit(limite)
    )
    # Serializar ObjectId
    for d in docs:
        d["_id"]        = str(d["_id"])
        d["usuario_id"] = str(d["usuario_id"])

    return {
        "total":        total,
        "pagina":       pagina,
        "total_paginas": max(1, -(-total // limite)),
        "transacciones": docs
    }


def resumen_por_usuario(usuario_id: str) -> list:
    col = _col()
    pipeline = [
        {"$match": {"usuario_id": ObjectId(usuario_id), "estado": "EXITOSA"}},
        {"$group": {
            "_id":            "$tipo",
            "tipo_label":     {"$first": "$tipo_label"},
            "cantidad":       {"$sum": 1},
            "total_monto":    {"$sum": "$monto"},
            "total_comision": {"$sum": "$comision"}
        }},
        {"$sort": {"cantidad": -1}}
    ]
    return list(col.aggregate(pipeline))


def recientes_por_usuario(usuario_id: str, n: int = 5) -> list:
    col  = _col()
    docs = list(
        col.find({"usuario_id": ObjectId(usuario_id)})
           .sort("timestamp", -1)
           .limit(n)
    )
    for d in docs:
        d["_id"]        = str(d["_id"])
        d["usuario_id"] = str(d["usuario_id"])
    return docs
