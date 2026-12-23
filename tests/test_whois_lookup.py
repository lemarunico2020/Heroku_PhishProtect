"""
Enriquecimiento WHOIS del dominio remitente (encargo ad-hoc, agosto 2026).
Ver docs/PROMPT_ClaudeCode_WHOIS.md para el encargo completo.

Todos los tests de esta suite van con la red MOCKEADA (nunca salen a la
red real) - ver conftest.py, fixture autouse no_real_network_whois_lookups,
que ademas protege al resto de la suite (build_analysis_result se llama
desde casi todos los tests via /api/v1/analyze_email). Las pruebas
manuales reales (.com/.co/.com.co, con red de verdad) se documentan por
separado en el resumen de la tarea, fuera de pytest.
"""
from datetime import datetime

import pytest

import whois_lookup

# Referencia a la funcion real, capturada en tiempo de coleccion (antes de
# que corra ningun fixture/monkeypatch). El fixture autouse de conftest.py
# reemplaza whois_lookup.lookup_domain_info por una version segura de red
# para el resto de la suite; el fixture autouse de mas abajo la restaura
# para los tests de este archivo, que ejercitan la logica real (cache,
# fallback .co, reintentos) mientras mantienen mockeadas solo las piezas
# de bajo nivel que tocarian la red (_python_whois, _raw_whois_query).
_REAL_LOOKUP_DOMAIN_INFO = whois_lookup.lookup_domain_info


@pytest.fixture(autouse=True)
def _use_real_lookup_domain_info_with_clean_cache(monkeypatch):
    monkeypatch.setattr(whois_lookup, "lookup_domain_info", _REAL_LOOKUP_DOMAIN_INFO)
    monkeypatch.setattr(whois_lookup, "_cache", {})
    # RDAP (respaldo de WHOIS) tambien sale a la red: por defecto, sin
    # respuesta. Los tests de RDAP lo reemplazan con respuestas simuladas.
    monkeypatch.setattr(whois_lookup, "_rdap_bootstrap_cache", {"ts": 0.0, "services": None})
    monkeypatch.setattr(whois_lookup, "_http_get_json", lambda *a, **k: None)


class _FakeWhoisResult:
    """Imita el objeto que devuelve whois.whois(): acceso por atributo."""

    def __init__(self, creation_date=None, registrar=None, country=None, dnssec=None):
        self.creation_date = creation_date
        self.registrar = registrar
        self.country = country
        self.dnssec = dnssec


def _fake_python_whois_module(whois_func):
    return type("FakePythonWhois", (), {"whois": staticmethod(whois_func)})


# ---------------------------------------------------------------------------
# extract_registrable_domain
# ---------------------------------------------------------------------------

def test_extract_domain_plain_com():
    assert whois_lookup.extract_registrable_domain("user@ejemplo-test.com") == "ejemplo-test.com"


def test_extract_domain_subdomain_com():
    assert whois_lookup.extract_registrable_domain("user@mail.ejemplo-test.com") == "ejemplo-test.com"


def test_extract_domain_plain_co():
    assert whois_lookup.extract_registrable_domain("user@ejemplo-test.co") == "ejemplo-test.co"


def test_extract_domain_com_co_with_subdomain():
    assert whois_lookup.extract_registrable_domain("user@sea.chrysalis-test.com.co") == "chrysalis-test.com.co"


def test_extract_domain_com_co_without_subdomain():
    assert whois_lookup.extract_registrable_domain("user@chrysalis-test.com.co") == "chrysalis-test.com.co"


def test_extract_domain_other_colombian_second_level_suffixes():
    assert whois_lookup.extract_registrable_domain("user@sub.universidad-test.edu.co") == "universidad-test.edu.co"
    assert whois_lookup.extract_registrable_domain("user@entidad-test.gov.co") == "entidad-test.gov.co"
    assert whois_lookup.extract_registrable_domain("user@empresa-test.net.co") == "empresa-test.net.co"


def test_extract_domain_name_and_angle_brackets_format():
    result = whois_lookup.extract_registrable_domain('"Soporte Seguridad" <soporte@ejemplo-remitente-test.com>')
    assert result == "ejemplo-remitente-test.com"


def test_extract_domain_non_colombian_domain_similar_looking():
    """
    Regresion del ejemplo del encargo: un dominio .com "comun" no debe
    confundirse con la familia .co solo por contener esas letras.
    """
    assert whois_lookup.extract_registrable_domain("user@sea.skylandoverseas-test.com") == "skylandoverseas-test.com"


def test_extract_domain_bare_domain_without_at():
    assert whois_lookup.extract_registrable_domain("mail.ejemplo-test.com") == "ejemplo-test.com"


def test_extract_domain_none_input_returns_none():
    assert whois_lookup.extract_registrable_domain(None) is None


def test_extract_domain_empty_string_returns_none():
    assert whois_lookup.extract_registrable_domain("") is None


def test_extract_domain_no_domain_present_returns_none():
    assert whois_lookup.extract_registrable_domain("no hay dominio aqui") is None


# ---------------------------------------------------------------------------
# _earliest_date
# ---------------------------------------------------------------------------

def test_earliest_date_single_datetime():
    assert whois_lookup._earliest_date(datetime(2020, 3, 15)) == "2020-03-15"


def test_earliest_date_list_takes_earliest():
    dates = [datetime(2021, 1, 1), datetime(2019, 6, 15), datetime(2022, 1, 1)]
    assert whois_lookup._earliest_date(dates) == "2019-06-15"


def test_earliest_date_none_returns_none():
    assert whois_lookup._earliest_date(None) is None


def test_earliest_date_empty_list_returns_none():
    assert whois_lookup._earliest_date([]) is None


def test_earliest_date_parses_iso_like_string():
    assert whois_lookup._earliest_date("2022-08-16T16:15:50.0Z") == "2022-08-16"


# ---------------------------------------------------------------------------
# lookup_domain_info (red mockeada)
# ---------------------------------------------------------------------------

def test_lookup_domain_info_uses_python_whois_when_available(monkeypatch):
    monkeypatch.setattr(whois_lookup, "_cache", {})

    def fake_whois(domain, timeout=5):
        assert domain == "ejemplo-mock-test.com"
        return _FakeWhoisResult(
            creation_date=datetime(2020, 5, 1),
            registrar="Registrar Falso Inc.",
            country="US",
            dnssec="unsigned",
        )

    monkeypatch.setattr(whois_lookup, "_python_whois", _fake_python_whois_module(fake_whois))

    result = whois_lookup.lookup_domain_info("ejemplo-mock-test.com")
    assert result == {
        "fecha_creacion_dominio": "2020-05-01",
        "dominio_registrado_en": "Registrar Falso Inc.",
        "pais": "US",
        "dnssec": "unsigned",
        "whois_ok": True,
        "fuente_fecha": "whois",
    }


def test_lookup_domain_info_python_whois_failure_returns_safe_default(monkeypatch):
    monkeypatch.setattr(whois_lookup, "_cache", {})

    def fake_whois(domain, timeout=5):
        raise Exception("timeout simulado")

    monkeypatch.setattr(whois_lookup, "_python_whois", _fake_python_whois_module(fake_whois))

    result = whois_lookup.lookup_domain_info("ejemplo-falla-test.com")
    assert result == {
        "fecha_creacion_dominio": None,
        "dominio_registrado_en": None,
        "pais": None,
        "dnssec": None,
        "whois_ok": False,
        "fuente_fecha": "ninguna",
    }


def test_lookup_domain_info_co_fallback_when_python_whois_has_no_date(monkeypatch):
    """Objetivo no negociable del encargo: .co debe devolver fecha, via el fallback crudo si hace falta."""
    monkeypatch.setattr(whois_lookup, "_cache", {})
    monkeypatch.setattr(
        whois_lookup, "_python_whois", _fake_python_whois_module(lambda d, timeout=5: _FakeWhoisResult())
    )

    def fake_raw_query(server, domain, timeout=5, attempts=2):
        assert server == whois_lookup._CO_REGISTRY_WHOIS_SERVER
        assert domain == "ejemplo-co-test.co"
        return (
            "Domain Name: EJEMPLO-CO-TEST.CO\n"
            "Creation Date: 2022-08-16T16:15:50.0Z\n"
            "Registrar: Falso Registrar SAS\n"
            "DNSSEC: unsigned\n"
        )

    monkeypatch.setattr(whois_lookup, "_raw_whois_query", fake_raw_query)

    result = whois_lookup.lookup_domain_info("ejemplo-co-test.co")
    assert result["fecha_creacion_dominio"] == "2022-08-16"
    assert result["dominio_registrado_en"] == "Falso Registrar SAS"
    assert result["dnssec"] == "unsigned"
    assert result["whois_ok"] is True


def test_lookup_domain_info_com_co_fallback_when_python_whois_has_no_date(monkeypatch):
    monkeypatch.setattr(whois_lookup, "_cache", {})
    monkeypatch.setattr(
        whois_lookup, "_python_whois", _fake_python_whois_module(lambda d, timeout=5: _FakeWhoisResult())
    )

    def fake_raw_query(server, domain, timeout=5, attempts=2):
        assert domain == "chrysalis-test.com.co"
        return "Creation Date: 2022-08-16T16:15:50.0Z\nRegistrar: Falso Registrar SAS\n"

    monkeypatch.setattr(whois_lookup, "_raw_whois_query", fake_raw_query)

    result = whois_lookup.lookup_domain_info("chrysalis-test.com.co")
    assert result["fecha_creacion_dominio"] == "2022-08-16"
    assert result["whois_ok"] is True


def test_lookup_domain_info_co_fallback_also_fails_returns_safe_default(monkeypatch):
    monkeypatch.setattr(whois_lookup, "_cache", {})
    monkeypatch.setattr(
        whois_lookup, "_python_whois", _fake_python_whois_module(lambda d, timeout=5: _FakeWhoisResult())
    )
    monkeypatch.setattr(whois_lookup, "_raw_whois_query", lambda *a, **k: None)

    result = whois_lookup.lookup_domain_info("ejemplo-co-sinfecha-test.co")
    assert result["whois_ok"] is False
    assert result["fecha_creacion_dominio"] is None


def test_lookup_domain_info_non_co_domain_never_uses_raw_fallback(monkeypatch):
    monkeypatch.setattr(whois_lookup, "_cache", {})
    monkeypatch.setattr(
        whois_lookup, "_python_whois", _fake_python_whois_module(lambda d, timeout=5: _FakeWhoisResult())
    )
    calls = []
    monkeypatch.setattr(whois_lookup, "_raw_whois_query", lambda *a, **k: calls.append(a) or None)

    result = whois_lookup.lookup_domain_info("ejemplo-sinfecha-test.com")
    assert calls == []
    assert result["whois_ok"] is False


def test_lookup_domain_info_none_domain_returns_safe_default_without_network(monkeypatch):
    calls = []
    monkeypatch.setattr(
        whois_lookup,
        "_python_whois",
        _fake_python_whois_module(lambda *a, **k: calls.append(a) or _FakeWhoisResult()),
    )

    result = whois_lookup.lookup_domain_info(None)
    assert calls == []
    assert result["whois_ok"] is False


def test_lookup_domain_info_uses_cache_on_second_call(monkeypatch):
    monkeypatch.setattr(whois_lookup, "_cache", {})
    call_count = {"n": 0}

    def fake_whois(domain, timeout=5):
        call_count["n"] += 1
        return _FakeWhoisResult(creation_date=datetime(2020, 1, 1))

    monkeypatch.setattr(whois_lookup, "_python_whois", _fake_python_whois_module(fake_whois))

    first = whois_lookup.lookup_domain_info("ejemplo-cache-test.com")
    second = whois_lookup.lookup_domain_info("ejemplo-cache-test.com")
    assert first == second
    assert call_count["n"] == 1


def test_lookup_domain_info_cache_expired_triggers_new_query(monkeypatch):
    call_count = {"n": 0}

    def fake_whois(domain, timeout=5):
        call_count["n"] += 1
        return _FakeWhoisResult(creation_date=datetime(2020, 1, 1))

    monkeypatch.setattr(whois_lookup, "_python_whois", _fake_python_whois_module(fake_whois))
    monkeypatch.setattr(
        whois_lookup,
        "_cache",
        {
            "ejemplo-ttl-test.com": (
                0,  # timestamp muy en el pasado -> vencido
                {
                    "fecha_creacion_dominio": "2000-01-01",
                    "dominio_registrado_en": None,
                    "pais": None,
                    "dnssec": None,
                    "whois_ok": True,
                },
            )
        },
    )

    result = whois_lookup.lookup_domain_info("ejemplo-ttl-test.com")
    assert call_count["n"] == 1
    assert result["fecha_creacion_dominio"] == "2020-01-01"


def test_lookup_domain_info_when_python_whois_unavailable(monkeypatch):
    monkeypatch.setattr(whois_lookup, "_cache", {})
    monkeypatch.setattr(whois_lookup, "_python_whois", None)

    result = whois_lookup.lookup_domain_info("ejemplo-sin-lib-test.com")
    assert result["whois_ok"] is False


def test_lookup_domain_info_python_whois_retries_on_transient_failure(monkeypatch):
    """Se observaron fallos intermitentes reales incluso contra .com; el modulo debe reintentar."""
    monkeypatch.setattr(whois_lookup, "_cache", {})
    attempts = {"n": 0}

    def flaky_whois(domain, timeout=5):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise Exception("fallo transitorio simulado")
        return _FakeWhoisResult(creation_date=datetime(2020, 1, 1))

    monkeypatch.setattr(whois_lookup, "_python_whois", _fake_python_whois_module(flaky_whois))

    result = whois_lookup.lookup_domain_info("ejemplo-flaky-test.com")
    assert attempts["n"] == 2
    assert result["whois_ok"] is True


# ---------------------------------------------------------------------------
# Mejoras dic 2026: dominio registrable con la Public Suffix List
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "header, expected",
    [
        ("user@mail.empresa-test.com.tr", "empresa-test.com.tr"),
        ("user@x.empresa-test.org.uk", "empresa-test.org.uk"),
        ("user@empresa-test.com.au", "empresa-test.com.au"),
        ("user@mail.universidad-test.ac.th", "universidad-test.ac.th"),
        ("user@empresa-test.co.kr", "empresa-test.co.kr"),
        ("user@empresa-test.com.es", "empresa-test.com.es"),
        ("user@sea.chrysalis-test.com.co", "chrysalis-test.com.co"),
        ("user@yellow-test.chat", "yellow-test.chat"),
    ],
)
def test_extract_domain_uses_public_suffix_list(header, expected):
    assert whois_lookup.extract_registrable_domain(header) == expected


def test_extract_domain_private_suffixes_are_not_used():
    # Seccion ICANN solamente: github.io/blogspot.com son el dominio con WHOIS.
    assert whois_lookup.extract_registrable_domain("user@algo-test.github.io") == "github.io"


def test_extract_domain_bare_public_suffix_returns_none():
    assert whois_lookup.extract_registrable_domain("user@com.tr") is None


@pytest.mark.parametrize("header", ['"monkey.org" <>', "<>", '"Soporte" < >', "monkey.org <"])
def test_extract_domain_empty_angle_address_returns_none(header):
    assert whois_lookup.extract_registrable_domain(header) is None


def test_extract_domain_idn_is_converted_to_punycode():
    assert whois_lookup.extract_registrable_domain("user@mañana-test.com") == "xn--maana-test-u9a.com"


def test_extract_domain_ip_literal_returns_none():
    assert whois_lookup.extract_registrable_domain("user@192.0.2.44") is None


# ---------------------------------------------------------------------------
# Mejoras dic 2026: RDAP como respaldo de WHOIS (red siempre simulada)
# ---------------------------------------------------------------------------

_REAL_HTTP_GET_JSON = whois_lookup._http_get_json

_BOOTSTRAP = {
    "version": "1.0",
    "services": [
        [["com", "net"], ["https://rdap.verisign-test.example/com/v1/"]],
        [["chat", "app"], ["https://rdap.identitydigital-test.example/rdap/"]],
        [["kg"], ["http://rdap.solo-http-test.example/"]],
    ],
}


def _rdap_domain(fecha="2018-09-05T12:00:00Z", registrar="Registrar RDAP Test", signed=False):
    return {
        "objectClassName": "domain",
        "ldhName": "YELLOW-TEST.CHAT",
        "events": [
            {"eventAction": "registration", "eventDate": fecha},
            {"eventAction": "expiration", "eventDate": "2030-09-05T12:00:00Z"},
        ],
        "secureDNS": {"delegationSigned": signed},
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", registrar]]]},
        ],
    }


def _no_date_whois(monkeypatch):
    monkeypatch.setattr(
        whois_lookup, "_python_whois", _fake_python_whois_module(lambda d, timeout=5: _FakeWhoisResult())
    )


def _fake_http(monkeypatch, responses):
    calls = []

    def fake(url, timeout=5):
        calls.append(url)
        return responses.get(url)

    monkeypatch.setattr(whois_lookup, "_http_get_json", fake)
    return calls


def test_rdap_used_when_whois_has_no_date(monkeypatch):
    _no_date_whois(monkeypatch)
    calls = _fake_http(monkeypatch, {
        whois_lookup._RDAP_BOOTSTRAP_URL: _BOOTSTRAP,
        "https://rdap.identitydigital-test.example/rdap/domain/yellow-test.chat": _rdap_domain(),
    })

    result = whois_lookup.lookup_domain_info("yellow-test.chat")

    assert result == {
        "fecha_creacion_dominio": "2018-09-05",
        "dominio_registrado_en": "Registrar RDAP Test",
        "pais": None,
        "dnssec": "unsigned",
        "whois_ok": True,
        "fuente_fecha": "rdap",
    }
    assert calls == [
        whois_lookup._RDAP_BOOTSTRAP_URL,
        "https://rdap.identitydigital-test.example/rdap/domain/yellow-test.chat",
    ]


def test_rdap_not_queried_when_whois_has_date(monkeypatch):
    monkeypatch.setattr(
        whois_lookup, "_python_whois",
        _fake_python_whois_module(lambda d, timeout=5: _FakeWhoisResult(creation_date=datetime(2013, 9, 23))),
    )
    calls = _fake_http(monkeypatch, {})

    result = whois_lookup.lookup_domain_info("balanzasvega-test.com")

    assert result["fecha_creacion_dominio"] == "2013-09-23"
    assert result["fuente_fecha"] == "whois"
    assert calls == []


def test_rdap_signed_delegation(monkeypatch):
    _no_date_whois(monkeypatch)
    _fake_http(monkeypatch, {
        whois_lookup._RDAP_BOOTSTRAP_URL: _BOOTSTRAP,
        "https://rdap.verisign-test.example/com/v1/domain/firmado-test.com": _rdap_domain(signed=True),
    })
    assert whois_lookup.lookup_domain_info("firmado-test.com")["dnssec"] == "signedDelegation"


def test_rdap_tld_without_rdap_keeps_co_whois_fallback(monkeypatch):
    """.co no esta en el bootstrap: la fecha sigue saliendo del WHOIS crudo."""
    _no_date_whois(monkeypatch)
    calls = _fake_http(monkeypatch, {whois_lookup._RDAP_BOOTSTRAP_URL: _BOOTSTRAP})
    monkeypatch.setattr(
        whois_lookup, "_raw_whois_query", lambda *a, **k: "Creation Date: 2000-02-02T00:00:00Z\n"
    )

    result = whois_lookup.lookup_domain_info("alianza-test.com.co")

    assert result["fecha_creacion_dominio"] == "2000-02-02"
    assert result["fuente_fecha"] == "whois"
    assert calls == []


def test_rdap_tld_absent_from_bootstrap_makes_no_domain_query(monkeypatch):
    _no_date_whois(monkeypatch)
    monkeypatch.setattr(whois_lookup, "_raw_whois_query", lambda *a, **k: None)
    calls = _fake_http(monkeypatch, {whois_lookup._RDAP_BOOTSTRAP_URL: _BOOTSTRAP})

    result = whois_lookup.lookup_domain_info("sinrdap-test.it")

    assert result["whois_ok"] is False
    assert result["fuente_fecha"] == "ninguna"
    assert calls == [whois_lookup._RDAP_BOOTSTRAP_URL]


def test_rdap_domain_not_found_returns_safe_default(monkeypatch):
    _no_date_whois(monkeypatch)
    _fake_http(monkeypatch, {whois_lookup._RDAP_BOOTSTRAP_URL: _BOOTSTRAP})  # dominio -> None (404)

    result = whois_lookup.lookup_domain_info("dado-de-baja-test.com")

    assert result["whois_ok"] is False
    assert result["fecha_creacion_dominio"] is None
    assert result["fuente_fecha"] == "ninguna"


def test_rdap_http_only_servers_are_ignored(monkeypatch):
    _no_date_whois(monkeypatch)
    calls = _fake_http(monkeypatch, {whois_lookup._RDAP_BOOTSTRAP_URL: _BOOTSTRAP})

    whois_lookup.lookup_domain_info("ejemplo-test.kg")

    assert calls == [whois_lookup._RDAP_BOOTSTRAP_URL]


def test_rdap_bootstrap_is_cached(monkeypatch):
    _no_date_whois(monkeypatch)
    calls = _fake_http(monkeypatch, {whois_lookup._RDAP_BOOTSTRAP_URL: _BOOTSTRAP})

    whois_lookup.lookup_domain_info("uno-test.com")
    whois_lookup.lookup_domain_info("dos-test.com")

    assert calls.count(whois_lookup._RDAP_BOOTSTRAP_URL) == 1


def test_rdap_bootstrap_failure_is_not_retried_on_every_email(monkeypatch):
    _no_date_whois(monkeypatch)
    calls = _fake_http(monkeypatch, {})  # IANA no responde

    whois_lookup.lookup_domain_info("uno-test.com")
    whois_lookup.lookup_domain_info("dos-test.com")

    assert calls == [whois_lookup._RDAP_BOOTSTRAP_URL]


def test_rdap_stale_bootstrap_is_reused_if_refresh_fails(monkeypatch):
    _no_date_whois(monkeypatch)
    vencido = whois_lookup.time.time() - whois_lookup._RDAP_BOOTSTRAP_TTL_SECONDS - 10
    monkeypatch.setattr(whois_lookup, "_rdap_bootstrap_cache", {"ts": vencido, "services": _BOOTSTRAP["services"]})
    _fake_http(monkeypatch, {
        "https://rdap.verisign-test.example/com/v1/domain/blueain-test.com": _rdap_domain(fecha="2025-09-04T18:23:47Z"),
    })

    result = whois_lookup.lookup_domain_info("blueain-test.com")

    assert result["fecha_creacion_dominio"] == "2025-09-04"
    assert result["fuente_fecha"] == "rdap"


def test_parse_rdap_without_registration_event():
    parsed = whois_lookup._parse_rdap_domain({"events": [{"eventAction": "expiration", "eventDate": "2030-01-01"}]})
    assert parsed["creation_date"] is None


def test_http_get_json_rejects_non_https():
    assert _REAL_HTTP_GET_JSON("http://data.iana.org/rdap/dns.json") is None
    assert _REAL_HTTP_GET_JSON("file:///etc/passwd") is None


class _FakeResponse:
    def __init__(self, body):
        self._body = body

    def read(self, n=-1):
        return self._body if n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _fake_opener(monkeypatch, body=None, error=None):
    class Opener:
        def open(self, request, timeout=None):
            assert request.full_url.startswith("https://")
            assert timeout == whois_lookup._RDAP_TIMEOUT_SECONDS
            if error:
                raise error
            return _FakeResponse(body)

    monkeypatch.setattr(whois_lookup, "_rdap_opener", Opener())


def test_http_get_json_parses_json(monkeypatch):
    _fake_opener(monkeypatch, body=b'{"services": []}')
    assert _REAL_HTTP_GET_JSON("https://rdap.test.example/x") == {"services": []}


def test_http_get_json_rejects_oversized_response(monkeypatch):
    _fake_opener(monkeypatch, body=b"x" * (whois_lookup._RDAP_MAX_RESPONSE_BYTES + 10))
    assert _REAL_HTTP_GET_JSON("https://rdap.test.example/x") is None


def test_http_get_json_http_error_returns_none(monkeypatch):
    import urllib.error
    _fake_opener(monkeypatch, error=urllib.error.HTTPError("https://rdap.test.example/x", 404, "Not Found", {}, None))
    assert _REAL_HTTP_GET_JSON("https://rdap.test.example/x") is None


def test_http_get_json_invalid_json_returns_none(monkeypatch):
    _fake_opener(monkeypatch, body=b"<html>no es json</html>")
    assert _REAL_HTTP_GET_JSON("https://rdap.test.example/x") is None


def test_redirect_to_http_is_refused():
    import urllib.request
    handler = whois_lookup._HttpsOnlyRedirectHandler()
    request = urllib.request.Request("https://rdap.test.example/domain/x.com")
    assert handler.redirect_request(request, None, 302, "Found", {}, "http://rdap.test.example/domain/x.com") is None
    assert handler.redirect_request(request, None, 302, "Found", {}, "https://otro.test.example/domain/x.com") is not None
