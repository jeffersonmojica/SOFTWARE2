"""
app.py
─────────────────────────────────────────────────────────────────────────────
Punto de entrada del sistema FinSecure.
Configuración simultánea de RENDIMIENTO y SEGURIDAD:

  SEGURIDAD:
    · Flask-Limiter: límite de peticiones por IP
    · Headers de seguridad HTTP via after_request
    · Validación de Content-Type en rutas POST

  RENDIMIENTO:
    · Pool de conexiones MongoDB (en utils/database.py)
    · Índices MongoDB creados al primer uso de cada colección
    · Compresión de respuestas JSON
─────────────────────────────────────────────────────────────────────────────
"""

import os
from flask import Flask, jsonify, send_from_directory
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv

from controllers.auth_controller import auth_bp
from controllers.transaccion_controller import tx_bp
from utils.database import get_db

load_dotenv()

app = Flask(__name__, static_folder="static")
CORS(app)

# ── Rate Limiting ─────────────────────────────────────────────────────────────
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["300 per hour", "60 per minute"],
    storage_uri="memory://"
)

# Límite más estricto en autenticación para evitar fuerza bruta
# CAMBIO PARTE 3: rate limit reducido de 20 a 10 intentos por 15min
limiter.limit("10 per 15 minutes")(auth_bp)

# ── Blueprints ────────────────────────────────────────────────────────────────
app.register_blueprint(auth_bp)
app.register_blueprint(tx_bp)

# ── Headers de seguridad HTTP ─────────────────────────────────────────────────
@app.after_request
def agregar_headers_seguridad(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"]         = "DENY"
    response.headers["X-XSS-Protection"]        = "1; mode=block"
    response.headers["Referrer-Policy"]          = "no-referrer"
    return response

# ── Frontend ──────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory("templates", "index.html")

# ── Health check ──────────────────────────────────────────────────────────────
@app.route("/api/health")
def health():
    return jsonify({"ok": True, "status": "FinSecure operativo"})

# ── Error handlers ────────────────────────────────────────────────────────────
@app.errorhandler(404)
def not_found(e):
    return jsonify({"ok": False, "mensaje": "Ruta no encontrada."}), 404

@app.errorhandler(429)
def rate_limit_exceeded(e):
    return jsonify({"ok": False, "mensaje": "Demasiadas peticiones. Espere e intente nuevamente."}), 429

@app.errorhandler(500)
def internal_error(e):
    return jsonify({"ok": False, "mensaje": "Error interno del servidor."}), 500


# ── Inicio ────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    try:
        get_db()   # Verificar conexión MongoDB al arrancar
    except Exception as e:
        print(f"❌ Error conectando a MongoDB: {e}")
        exit(1)

    port = int(os.getenv("PORT", 5000))
    debug = os.getenv("FLASK_ENV") == "development"
    print(f"🚀 FinSecure corriendo en http://localhost:{port}")
    print(f"🔒 Seguridad: JWT + Rate Limiting + Headers HTTP + Hash Integridad")
    app.run(host="0.0.0.0", port=port, debug=debug)
