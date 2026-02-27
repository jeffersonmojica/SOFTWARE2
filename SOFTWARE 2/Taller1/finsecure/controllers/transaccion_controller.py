"""
controllers/transaccion_controller.py
─────────────────────────────────────────────────────────────────────────────
Lógica central del sistema de transacciones.
Decisiones técnicas implementadas:
  1. Validación completa antes de cualquier escritura     → SEGURIDAD
  2. Concurrencia optimista con version_doc              → SEGURIDAD + consistencia
  3. Hash de integridad HMAC-SHA256 por transacción      → SEGURIDAD
  4. Índices en MongoDB para paginación rápida           → RENDIMIENTO
  5. Agregación en servidor para resúmenes (no en app)   → RENDIMIENTO
─────────────────────────────────────────────────────────────────────────────
"""

from flask import Blueprint, request, jsonify, g
from models.transaccion import (
    TIPOS, crear_transaccion, calcular_comision,
    listar_por_usuario, resumen_por_usuario, recientes_por_usuario
)
from models.usuario import buscar_por_id, actualizar_saldo
from models.audit_log import registrar
from utils.security import generar_hash_integridad
from middlewares.auth_middleware import token_requerido
from datetime import datetime, timezone

tx_bp = Blueprint("transacciones", __name__, url_prefix="/api/transacciones")


# ── POST /api/transacciones ───────────────────────────────────────────────────
@tx_bp.route("", methods=["POST"])
@token_requerido
def crear():
    data        = request.get_json() or {}
    tipo        = data.get("tipo", "").upper()
    descripcion = data.get("descripcion", "")
    usuario_id  = str(g.usuario["_id"])

    # ── 1. Validar tipo ───────────────────────────────────────────────────────
    if tipo not in TIPOS:
        return jsonify({
            "ok": False,
            "mensaje": f"Tipo inválido. Opciones: {', '.join(TIPOS.keys())}"
        }), 400

    # ── 2. Validar monto ──────────────────────────────────────────────────────
    try:
        monto = float(data.get("monto", 0))
        if monto <= 0:
            raise ValueError()
    except (ValueError, TypeError):
        return jsonify({"ok": False, "mensaje": "El monto debe ser un número positivo."}), 400

    # ── 3. Obtener usuario fresco (con version_doc para concurrencia) ─────────
    usuario = buscar_por_id(usuario_id)
    if not usuario:
        return jsonify({"ok": False, "mensaje": "Usuario no encontrado."}), 404

    saldo_antes  = usuario["saldo"]
    version_doc  = usuario["version_doc"]
    comision     = calcular_comision(tipo, monto)
    monto_total  = round(monto + comision, 2)

    # ── 4. Validar saldo suficiente ───────────────────────────────────────────
    if tipo != "DEPOSITO" and saldo_antes < monto_total:
        registrar("ERROR_VALIDACION", False, usuario_id,
                  f"Saldo insuficiente. Saldo: {saldo_antes}, requerido: {monto_total}",
                  request.remote_addr)
        return jsonify({
            "ok": False,
            "mensaje": (
                f"Saldo insuficiente. "
                f"Saldo actual: ${saldo_antes:.2f} | "
                f"Monto + comisión: ${monto_total:.2f}"
            )
        }), 422

    # ── 5. Calcular nuevo saldo ───────────────────────────────────────────────
    if tipo == "DEPOSITO":
        saldo_despues = round(saldo_antes + monto - comision, 2)
    else:
        saldo_despues = round(saldo_antes - monto_total, 2)

    # ── 6. Actualizar saldo con control de concurrencia optimista ─────────────
    actualizado = actualizar_saldo(usuario_id, saldo_despues, version_doc)
    if not actualizado:
        # Otra transacción concurrente modificó el saldo → reintentar
        registrar("ERROR_VALIDACION", False, usuario_id,
                  "Conflicto de concurrencia detectado", request.remote_addr)
        return jsonify({
            "ok": False,
            "mensaje": "Conflicto de concurrencia. Por favor, intente nuevamente."
        }), 409

    # ── 7. Generar hash de integridad ─────────────────────────────────────────
    ts = datetime.now(timezone.utc).isoformat()
    hash_integridad = generar_hash_integridad(
        usuario_id=usuario_id, tipo=tipo, monto=monto,
        comision=comision, monto_total=monto_total,
        saldo_antes=saldo_antes, saldo_despues=saldo_despues,
        timestamp=ts
    )

    # ── 8. Persistir transacción ──────────────────────────────────────────────
    tx = crear_transaccion(
        usuario_id=usuario_id, tipo=tipo, monto=monto,
        descripcion=descripcion, saldo_antes=saldo_antes,
        saldo_despues=saldo_despues, hash_integridad=hash_integridad,
        ip=request.remote_addr
    )

    # ── 9. Registrar en auditoría ─────────────────────────────────────────────
    registrar("CREAR_TRANSACCION", True, usuario_id,
              f"{tipo} ${monto:.2f} | comisión ${comision:.2f} | saldo nuevo ${saldo_despues:.2f}",
              request.remote_addr,
              metadata={"transaccion_id": str(tx["_id"]), "tipo": tipo, "monto": monto})

    return jsonify({
        "ok": True,
        "mensaje": "Transacción realizada exitosamente.",
        "transaccion": {
            "id":           str(tx["_id"]),
            "tipo":         tipo,
            "tipo_label":   TIPOS[tipo]["label"],
            "monto":        monto,
            "comision":     comision,
            "monto_total":  monto_total,
            "saldo_antes":  saldo_antes,
            "saldo_despues": saldo_despues,
            "descripcion":  tx["descripcion"],
            "fecha":        tx["timestamp"]
        },
        "saldo_actual": saldo_despues
    }), 201


# ── GET /api/transacciones ────────────────────────────────────────────────────
@tx_bp.route("", methods=["GET"])
@token_requerido
def listar():
    limite = min(int(request.args.get("limite", 20)), 100)
    pagina = max(int(request.args.get("pagina", 1)), 1)
    tipo   = request.args.get("tipo")
    resultado = listar_por_usuario(str(g.usuario["_id"]), limite, pagina, tipo)
    return jsonify({"ok": True, **resultado})


# ── GET /api/transacciones/resumen ────────────────────────────────────────────
@tx_bp.route("/resumen", methods=["GET"])
@token_requerido
def resumen():
    uid      = str(g.usuario["_id"])
    usuario  = buscar_por_id(uid)
    stats    = resumen_por_usuario(uid)
    recientes = recientes_por_usuario(uid, 5)

    registrar("CONSULTA_RESUMEN", True, uid,
              "Resumen consultado", request.remote_addr)

    return jsonify({
        "ok": True,
        "resumen": {
            "usuario": {
                "nombre":       usuario["nombre"],
                "email":        usuario["email"],
                "saldo_actual": usuario["saldo"]
            },
            "por_tipo": [
                {
                    "tipo":           s["_id"],
                    "tipo_label":     s["tipo_label"],
                    "cantidad":       s["cantidad"],
                    "total_monto":    round(s["total_monto"], 2),
                    "total_comision": round(s["total_comision"], 2)
                }
                for s in stats
            ],
            "recientes": recientes
        }
    })
