"""
utils/security.py
─────────────────────────────────────────────────────────────────────────────
Módulo de seguridad:
  · Cifrado/descifrado AES-256-CBC para datos sensibles
  · HMAC-SHA256 para integridad de transacciones
  · Hash bcrypt para contraseñas (via modelo)
─────────────────────────────────────────────────────────────────────────────
Decisión de diseño: se prioriza seguridad → todo campo sensible se cifra
antes de persistir, y cada transacción lleva un hash de integridad para
detectar manipulaciones directas en la base de datos.
"""

import os
import hmac
import hashlib
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from dotenv import load_dotenv

load_dotenv()

# ── Clave AES-256: se deriva con SHA-256 para garantizar 32 bytes exactos ────
def _get_aes_key() -> bytes:
    raw = os.getenv("ENCRYPTION_KEY", "fallback_dev_key_solo_para_pruebas")
    return hashlib.sha256(raw.encode()).digest()


def cifrar(texto: str) -> str:
    """Cifra un texto con AES-256-CBC. Devuelve iv:cifrado en base64."""
    iv       = os.urandom(16)
    key      = _get_aes_key()
    # PKCS7 padding manual
    data     = texto.encode()
    pad_len  = 16 - (len(data) % 16)
    data    += bytes([pad_len] * pad_len)

    cipher   = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc      = cipher.encryptor()
    cifrado  = enc.update(data) + enc.finalize()

    iv_b64  = base64.b64encode(iv).decode()
    enc_b64 = base64.b64encode(cifrado).decode()
    return f"{iv_b64}:{enc_b64}"


def descifrar(texto_cifrado: str) -> str:
    """Descifra un texto cifrado con AES-256-CBC."""
    iv_b64, enc_b64 = texto_cifrado.split(":")
    iv      = base64.b64decode(iv_b64)
    cifrado = base64.b64decode(enc_b64)
    key     = _get_aes_key()

    cipher  = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    dec     = cipher.decryptor()
    data    = dec.update(cifrado) + dec.finalize()
    pad_len = data[-1]
    return data[:-pad_len].decode()


def generar_hash_integridad(usuario_id: str, tipo: str, monto: float,
                             comision: float, monto_total: float,
                             saldo_antes: float, saldo_despues: float,
                             timestamp: str) -> str:
    """
    HMAC-SHA256 sobre los campos críticos de una transacción.
    Permite detectar si alguien modificó directamente la BD.
    """
    secret  = os.getenv("JWT_SECRET", "secret_dev").encode()
    payload = f"{usuario_id}|{tipo}|{monto}|{comision}|{monto_total}|{saldo_antes}|{saldo_despues}|{timestamp}"
    return hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()


def verificar_integridad(transaccion: dict) -> bool:
    """Verifica que el hash almacenado coincida con los datos actuales."""
    esperado = generar_hash_integridad(
        usuario_id    = str(transaccion["usuario_id"]),
        tipo          = transaccion["tipo"],
        monto         = transaccion["monto"],
        comision      = transaccion["comision"],
        monto_total   = transaccion["monto_total"],
        saldo_antes   = transaccion["saldo_antes"],
        saldo_despues = transaccion["saldo_despues"],
        timestamp     = transaccion["timestamp"]
    )
    return hmac.compare_digest(esperado, transaccion.get("hash_integridad", ""))
