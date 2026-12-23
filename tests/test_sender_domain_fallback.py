"""
Mejora dic 2026: remitente con From sin direccion ('"monkey.org" <>').
El dominio sale del Return-Path y, si no, del Sender; nunca se devuelve el
texto con comillas como si fuera un dominio. Red mockeada (conftest.py).
"""
import json
from io import BytesIO

import iocs
from contract_schema import assert_matches_success_contract


def test_from_with_address_wins():
    headers = {"return_path": "<rebote@otro-test.com>", "sender": "x@tercero-test.com"}
    assert iocs.resolve_sender_domain("Banco <aviso@mail.banco-test.com>", headers) == ("banco-test.com", "from")


def test_empty_from_uses_return_path():
    headers = {"return_path": "<rebote@envio.atacante-test.com>"}
    assert iocs.resolve_sender_domain('"monkey.org" <>', headers) == ("atacante-test.com", "return_path")


def test_empty_from_and_null_return_path_uses_sender():
    headers = {"return_path": "<>", "sender": "Envios <envios@remitente-test.org.uk>"}
    assert iocs.resolve_sender_domain('"monkey.org" <>', headers) == ("remitente-test.org.uk", "sender")


def test_nothing_usable_returns_none():
    assert iocs.resolve_sender_domain('"monkey.org" <>', {"return_path": "<>"}) == (None, None)
    assert iocs.resolve_sender_domain("", None) == (None, None)


def test_whois_block_never_returns_quoted_display_name():
    block = iocs._build_sender_domain_whois_info('"monkey.org" <>', {"return_path": None})
    assert block["dominio_remitente"] is None
    assert block["origen_dominio"] is None
    assert block["whois_ok"] is False
    assert block["fuente_fecha"] == "ninguna"


def test_analyze_email_empty_from_takes_domain_from_return_path(client, api_key, fixtures_dir):
    content = (fixtures_dir / "sample_empty_from.eml").read_bytes()
    response = client.post(
        "/api/v1/analyze_email",
        data={"email_file": (BytesIO(content), "sample_empty_from.eml")},
        headers={"X-API-Key": api_key},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    payload = json.loads(response.data)
    assert_matches_success_contract(payload)
    info = payload["data"]["info_dominio_remitente"]
    assert info["dominio_remitente"] == "atacante-remitente-test.com"
    assert info["origen_dominio"] == "return_path"
    # sender es interno: no se agrega a cabeceras_email.
    assert "sender" not in payload["data"]["cabeceras_email"]
