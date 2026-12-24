"""
Destinatarios originales del correo analizado (email_metadata.destinatarios).

Quien reporta el correo a PhishProtect puede ser distinto del destinatario
original, y el correo pudo ir a varias personas (Para, CC, CCO o una lista).
La API entrega la lista separada por tipo para que TI sepa a quienes llego.
"""
import json
import os
import tempfile
from types import SimpleNamespace
from email.message import EmailMessage

import iocs
from parsers.eml import analyze_eml
from parsers.msg import recipients_from_msg


def _eml(headers, body="Hola"):
    msg = EmailMessage()
    for k, v in headers:
        msg[k] = v
    msg.set_content(body)
    fd, path = tempfile.mkstemp(suffix=".eml")
    with os.fdopen(fd, "wb") as f:
        f.write(bytes(msg))
    return path


def test_build_recipients_normaliza_y_une_sin_repetir():
    r = iocs.build_recipients(
        para=['"Perez, Ana" <Ana@Empresa.com>, jefe@empresa.com'],
        cc=["Equipo <equipo@empresa.com>", "ana@empresa.com"],
        cco=[],
        delivered_to=["ANA@empresa.com"],
    )
    assert r["para"] == ["ana@empresa.com", "jefe@empresa.com"]
    assert r["cc"] == ["equipo@empresa.com", "ana@empresa.com"]
    assert r["cco"] == []
    assert r["delivered_to"] == ["ana@empresa.com"]
    assert r["todos"] == ["ana@empresa.com", "jefe@empresa.com", "equipo@empresa.com"]


def test_build_recipients_vacio_por_defecto():
    assert iocs.build_recipients() == {"para": [], "cc": [], "cco": [], "delivered_to": [], "todos": []}


def test_eml_varios_destinatarios_para_y_cc(monkeypatch):
    monkeypatch.setattr(iocs.whois_lookup, "lookup_domain_info", lambda *a, **k: {})
    path = _eml([
        ("From", "Atacante <a@malo.example>"),
        ("To", '"Marin, Leonel" <lmarin@cliente.example>, compras@cliente.example'),
        ("Cc", "Gerencia <gerencia@cliente.example>"),
        ("Delivered-To", "compras@cliente.example"),
        ("Subject", "Factura pendiente"),
    ])
    try:
        result = analyze_eml(path)
    finally:
        os.remove(path)
    d = result["email_metadata"]["destinatarios"]
    assert d["para"] == ["lmarin@cliente.example", "compras@cliente.example"]
    assert d["cc"] == ["gerencia@cliente.example"]
    assert d["delivered_to"] == ["compras@cliente.example"]
    assert d["todos"] == ["lmarin@cliente.example", "compras@cliente.example", "gerencia@cliente.example"]
    # El campo "to" de siempre no cambia (compatibilidad con n8n)
    assert "lmarin@cliente.example" in result["email_metadata"]["to"]


def test_eml_sin_para_usa_delivered_to(monkeypatch):
    monkeypatch.setattr(iocs.whois_lookup, "lookup_domain_info", lambda *a, **k: {})
    path = _eml([
        ("From", "Atacante <a@malo.example>"),
        ("To", "undisclosed-recipients:;"),
        ("X-Original-To", "tesoreria@cliente.example"),
        ("Subject", "Pago"),
    ])
    try:
        result = analyze_eml(path)
    finally:
        os.remove(path)
    d = result["email_metadata"]["destinatarios"]
    assert d["para"] == []
    assert d["delivered_to"] == ["tesoreria@cliente.example"]
    assert d["todos"] == ["tesoreria@cliente.example"]


def test_msg_agrupa_para_cc_y_cco():
    recips = [
        SimpleNamespace(email="Ana@Cliente.example", type=1),
        SimpleNamespace(email="jefe@cliente.example", type=1),
        SimpleNamespace(email="copia@cliente.example", type=2),
        SimpleNamespace(email="oculto@cliente.example", type=3),
        SimpleNamespace(email=None, type=1),
    ]
    header = EmailMessage()
    header["Delivered-To"] = "ana@cliente.example"
    d = recipients_from_msg(recips, header)
    assert d["para"] == ["ana@cliente.example", "jefe@cliente.example"]
    assert d["cc"] == ["copia@cliente.example"]
    assert d["cco"] == ["oculto@cliente.example"]
    assert d["delivered_to"] == ["ana@cliente.example"]
    assert d["todos"] == ["ana@cliente.example", "jefe@cliente.example", "copia@cliente.example", "oculto@cliente.example"]


def test_msg_sin_tipo_ni_cabeceras():
    d = recipients_from_msg([SimpleNamespace(email="x@cliente.example")], None)
    assert d["para"] == ["x@cliente.example"] and d["todos"] == ["x@cliente.example"]
