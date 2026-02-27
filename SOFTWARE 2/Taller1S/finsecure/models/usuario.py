"""
models/usuario.py
─────────────────────────────────────────────────────────────────────────────
Modelo de Usuario:
  · Contraseñas hasheadas con bcrypt (cost=12) → nunca se almacena texto plano
  · Índice único en email para integridad y rendimiento de búsqueda
  · Campo version_doc para control de concurrencia optimista
─────────────────────────────────────────────────────────────────────────────
"""

import bcrypt
from datetime import datetime, timezone
from bson import ObjectId
from utils.database import get_collection


def _col():
    col = get_collection("usuarios")
    # Índice único en email (idempotente)
    col.create_index("email", unique=True, background=True)
    return col


# ── Crear usuario ─────────────────────────────────────────────────────────────
def crear_usuario(nombre: str, email: str, password: str, saldo_inicial: float = 1000.0) -> dict:
    col = _col()

    # CAMBIO PARTE 3: rounds 12 → 14 (fuerza bruta prácticamente inviable)
    # Trade-off: ~250ms antes → ~900ms ahora. Aceptado por prioridad seguridad.
    salt  = bcrypt.gensalt(rounds=14)
    hashed = bcrypt.hashpw(password.encode(), salt).decode()

    doc = {
        "nombre":      nombre.strip(),
        "email":       email.lower().strip(),
        "password":    hashed,
        "saldo":       round(saldo_inicial, 2),
        "activo":      True,
        "version_doc": 0,        # control de concurrencia optimista
        "creado_en":   datetime.now(timezone.utc),
        "actualizado_en": datetime.now(timezone.utc)
    }
    resultado = col.insert_one(doc)
    doc["_id"] = resultado.inserted_id
    return doc


# ── Buscar por email ──────────────────────────────────────────────────────────
def buscar_por_email(email: str) -> dict | None:
    return _col().find_one({"email": email.lower().strip()})


# ── Buscar por ID ─────────────────────────────────────────────────────────────
def buscar_por_id(usuario_id: str) -> dict | None:
    try:
        return _col().find_one({"_id": ObjectId(usuario_id)})
    except Exception:
        return None


# ── Verificar contraseña ──────────────────────────────────────────────────────
def verificar_password(password_plano: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password_plano.encode(), password_hash.encode())


# ── Actualizar saldo con concurrencia optimista ───────────────────────────────
def actualizar_saldo(usuario_id: str, nuevo_saldo: float, version_actual: int) -> bool:
    """
    Actualiza el saldo SOLO si version_doc coincide.
    Esto evita condiciones de carrera (race condition) entre transacciones concurrentes.
    Retorna True si actualizó, False si hubo conflicto de versión.
    """
    resultado = _col().update_one(
        {
            "_id":        ObjectId(usuario_id),
            "version_doc": version_actual          # clave del control optimista
        },
        {
            "$set": {
                "saldo":          round(nuevo_saldo, 2),
                "actualizado_en": datetime.now(timezone.utc)
            },
            "$inc": {"version_doc": 1}             # incrementar versión
        }
    )
    return resultado.modified_count == 1
