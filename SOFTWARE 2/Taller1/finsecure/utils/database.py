"""
utils/database.py
─────────────────────────────────────────────────────────────────────────────
Conexión a MongoDB Atlas con pool de conexiones (rendimiento) y
write-concern majority (seguridad de escritura).
─────────────────────────────────────────────────────────────────────────────
Trade-off documentado:
  · maxPoolSize=20  → rendimiento: reutilización de conexiones
  · w="majority"   → seguridad: confirmación en réplica primaria y secundaria
  · retryWrites     → resiliencia automática ante fallos transitorios
"""

import os
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure
from dotenv import load_dotenv

load_dotenv()

_client = None
_db     = None


def get_db():
    """Retorna instancia de la base de datos (singleton con pool)."""
    global _client, _db
    if _db is None:
        uri = os.getenv("MONGO_URI")
        if not uri:
            raise ValueError("MONGO_URI no definida en .env")

        _client = MongoClient(
            uri,
            maxPoolSize=20,          # pool: hasta 20 conexiones simultáneas
            minPoolSize=2,           # mínimo 2 conexiones siempre abiertas
            serverSelectionTimeoutMS=5000,
            socketTimeoutMS=45000,
            connectTimeoutMS=10000,
            retryWrites=True,
            w="majority"             # write-concern: confirmación en réplica
        )
        # Verificar conectividad
        _client.admin.command("ping")
        _db = _client["finsecure"]
        print("✅ Conectado a MongoDB Atlas")
    return _db


def get_collection(nombre: str):
    return get_db()[nombre]
