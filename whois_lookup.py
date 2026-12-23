"""
Enriquecimiento WHOIS del dominio remitente: fecha de creacion, registrador,
pais y dnssec, cuando estan disponibles. Modulo aislado del resto del
pipeline de analisis (find_iocs/d8s no se tocan): cualquier fallo (timeout,
TLD desconocido, dominio no encontrado, error de red) se traduce en
whois_ok=False con el resto de los campos en None. Nunca se propaga una
excepcion hacia build_analysis_result().

Usa python-whois (import `whois`), que consulta WHOIS por socket (puerto
43) directamente -sin depender del binario `whois` del sistema, que puede
no estar presente en el contenedor Docker-.

Para dominios de la familia .co (incluye .com.co, .edu.co, .gov.co, etc.,
todos registros de segundo nivel bajo el mismo TLD .co) se agrega un
fallback: si python-whois no devuelve fecha de creacion, se consulta
directamente por socket al servidor WHOIS autoritativo del registro .co.

Nota sobre el servidor WHOIS de .co: la guia "whois.nic.co" que circula en
varios tutoriales NO EXISTE (NXDOMAIN). El servidor autoritativo real,
confirmado consultando `whois.iana.org` (registro IANA del TLD .co) el
2026-08-22, es `whois.registry.co` (operado por CentralNic para el
Ministerio TIC de Colombia).

Mejoras de diciembre 2026 (ver status.md, "Mejoras WHOIS/RDAP"):
- El dominio registrable se calcula con la Public Suffix List (paquete
  `publicsuffixlist`, seccion ICANN, lista empaquetada y fijada con la
  version del paquete; sin descargas en tiempo de ejecucion). Antes se
  tomaban las dos ultimas etiquetas con una excepcion a mano para .com.co,
  y para .com.tr, .org.uk, .com.au, etc. se guardaba solo el sufijo.
- Si WHOIS no devuelve fecha, se consulta RDAP: el servidor del TLD sale
  del bootstrap oficial de IANA (https://data.iana.org/rdap/dns.json,
  cacheado 24 h) y la fecha es el evento "registration". No se usa
  rdap.org (limita con 429). .co, .it y .jp no tienen RDAP en el
  bootstrap: para ellos WHOIS sigue siendo la unica fuente.
- `fuente_fecha` indica de donde salio la fecha: whois | rdap | ninguna.
  `whois_ok` sigue significando "se obtuvo fecha de creacion" (lo usa el
  flujo de n8n), ahora sin importar la fuente.
"""
import json
import logging
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

try:
    import whois as _python_whois
except ImportError:  # pragma: no cover - solo si la dependencia no esta instalada
    _python_whois = None

try:
    from publicsuffixlist import PublicSuffixList
    # Solo la seccion ICANN: los sufijos "privados" (github.io,
    # blogspot.com...) no tienen WHOIS/RDAP propio por subdominio.
    _PSL = PublicSuffixList(only_icann=True)
except ImportError:  # pragma: no cover - solo si la dependencia no esta instalada
    _PSL = None

logger = logging.getLogger(__name__)

# Timeout corto por consulta WHOIS (cada intento individual, ya sea via
# python-whois o el fallback crudo).
WHOIS_TIMEOUT_SECONDS = 5

# Cantidad de intentos para la consulta primaria (python-whois). Se
# observaron fallos intermitentes de resolucion/conexion incluso contra
# TLDs tan comunes como .com; un segundo intento resuelve la mayoria.
_PYTHON_WHOIS_ATTEMPTS = 2

# Cache en memoria por dominio registrable, para no repetir consultas ni
# ser bloqueado por rate-limit del registro. TTL de 24 horas.
_CACHE_TTL_SECONDS = 24 * 60 * 60
_cache = {}

# RDAP (respaldo cuando WHOIS no trae fecha).
_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_RDAP_TIMEOUT_SECONDS = 5
_RDAP_MAX_RESPONSE_BYTES = 1024 * 1024
_RDAP_BOOTSTRAP_TTL_SECONDS = 24 * 60 * 60
# Si la descarga del bootstrap falla, no se reintenta en cada correo:
# se espera este tiempo antes de volver a pedirlo.
_RDAP_BOOTSTRAP_RETRY_SECONDS = 5 * 60
_RDAP_USER_AGENT = "PhishProtect-IOC-Finder/1.2"
_rdap_bootstrap_cache = {"ts": 0.0, "services": None}

# Nombre de dominio valido en ASCII (tras convertir IDN a punycode).
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?=[a-z0-9-]*[a-z])[a-z0-9-]{2,63}$")
_ANGLE_ADDR_RE = re.compile(r"<([^<>]*)>")

# Servidor WHOIS autoritativo del registro .co, usado como fallback para
# toda la familia .co (incluye .com.co, .edu.co, etc. -son registros de
# segundo nivel bajo el mismo TLD .co, servidos por el mismo WHOIS-).
_CO_REGISTRY_WHOIS_SERVER = "whois.registry.co"

_RAW_FIELD_PATTERNS = {
    "creation_date": re.compile(
        r"(?im)^\s*(?:creation date|created(?: on)?|domain registration date)\s*:\s*(.+)$"
    ),
    "registrar": re.compile(r"(?im)^\s*registrar\s*:\s*(.+)$"),
    "country": re.compile(r"(?im)^\s*(?:registrant\s+)?country\s*:\s*(.+)$"),
    "dnssec": re.compile(r"(?im)^\s*dnssec\s*:\s*(.+)$"),
}

_DATE_IN_STRING_RE = re.compile(r"(\d{4}-\d{2}-\d{2})")

_EMPTY_RESULT = {
    "fecha_creacion_dominio": None,
    "dominio_registrado_en": None,
    "pais": None,
    "dnssec": None,
    "whois_ok": False,
    "fuente_fecha": "ninguna",
}


def extract_registrable_domain(header_value):
    """
    Extrae el dominio registrable de un header de direccion (From,
    Return-Path, Sender). Soporta "Nombre <user@dominio.com>",
    "user@dominio.com" y "dominio.com" a secas. El dominio registrable se
    calcula con la Public Suffix List (seccion ICANN): "sea.chrysalis.com.co"
    -> "chrysalis.com.co", "mail.empresa.com.tr" -> "empresa.com.tr".

    Devuelve None si no hay nada razonable que extraer, incluido el caso
    de direccion vacia entre <> (ej. '"monkey.org" <>': el texto entre
    comillas es solo el nombre visible, no un dominio).
    """
    if not header_value or not isinstance(header_value, str):
        return None

    if "<" in header_value or ">" in header_value:
        bracketed = _ANGLE_ADDR_RE.findall(header_value)
        if not bracketed:
            return None
        address = bracketed[-1].strip()
    else:
        address = header_value.strip()

    if not address:
        return None

    domain = address.rsplit("@", 1)[-1] if "@" in address else address
    domain = domain.strip().strip("\"'").strip().strip(".").lower()
    domain = domain.split("/")[0].split(":")[0].split("?")[0]

    if not domain or "." not in domain:
        return None

    try:
        domain = domain.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None

    if not _DOMAIN_RE.match(domain):
        return None

    if _PSL is not None:
        return _PSL.privatesuffix(domain)

    # Sin la lista (no deberia pasar: es dependencia fija), ultimo recurso.
    return ".".join(domain.split(".")[-2:])  # pragma: no cover


def lookup_domain_info(registrable_domain):
    """
    Devuelve un dict con fecha_creacion_dominio/dominio_registrado_en/
    pais/dnssec/whois_ok/fuente_fecha para el dominio registrable dado.
    Orden: python-whois -> WHOIS crudo (.co) -> RDAP. Nunca lanza
    excepciones: cualquier fallo se traduce en whois_ok=False,
    fuente_fecha="ninguna" y el resto de los campos en None.
    """
    if not registrable_domain:
        return dict(_EMPTY_RESULT)

    cached = _cache.get(registrable_domain)
    if cached is not None and (time.time() - cached[0]) < _CACHE_TTL_SECONDS:
        return dict(cached[1])

    try:
        result = _lookup_domain_info_uncached(registrable_domain)
    except Exception as e:
        # Defensa en profundidad: aunque cada paso interno ya atrapa sus
        # propios errores, esto garantiza que un fallo inesperado en esta
        # funcion jamas se propague hacia build_analysis_result().
        logger.warning(f"Fallo inesperado en lookup WHOIS de '{registrable_domain}': {str(e)}")
        result = dict(_EMPTY_RESULT)

    _cache[registrable_domain] = (time.time(), dict(result))
    return result


def _lookup_domain_info_uncached(domain):
    result = dict(_EMPTY_RESULT)

    parsed = _query_python_whois(domain)
    if parsed is not None and parsed.get("creation_date"):
        return _fill_result(result, parsed, "whois")

    # Fallback: consulta cruda al registro .co, para dominios de esa
    # familia cuando python-whois no devolvio fecha de creacion. Objetivo
    # no negociable del encargo: .co y .com.co deben devolver fecha.
    if _is_co_family(domain):
        raw_text = _raw_whois_query(_CO_REGISTRY_WHOIS_SERVER, domain)
        if raw_text:
            fallback_parsed = _parse_raw_whois(raw_text)
            if fallback_parsed.get("creation_date"):
                return _fill_result(result, fallback_parsed, "whois")

    # Respaldo RDAP: desde 2025 muchos gTLD apagaron WHOIS (ICANN dejo de
    # exigirlo) y solo responden por RDAP.
    rdap_parsed = _query_rdap(domain)
    if rdap_parsed is not None and rdap_parsed.get("creation_date"):
        return _fill_result(result, rdap_parsed, "rdap")

    return result


def _fill_result(result, parsed, fuente):
    result["fecha_creacion_dominio"] = parsed.get("creation_date")
    result["dominio_registrado_en"] = parsed.get("registrar")
    result["pais"] = parsed.get("country")
    result["dnssec"] = parsed.get("dnssec")
    result["whois_ok"] = True
    result["fuente_fecha"] = fuente
    return result


def _is_co_family(domain):
    labels = domain.split(".")
    return bool(labels) and labels[-1] == "co"


def _query_python_whois(domain, timeout=WHOIS_TIMEOUT_SECONDS, attempts=_PYTHON_WHOIS_ATTEMPTS):
    """
    Consulta con python-whois (socket puro, sin binario del sistema).
    Reintenta hasta `attempts` veces ante fallos transitorios de
    conexion/resolucion (observados incluso contra TLDs comunes como
    .com). Devuelve un dict normalizado (creation_date ya formateada como
    'YYYY-MM-DD') o None si no se obtuvo fecha en ningun intento.
    """
    if _python_whois is None:
        logger.warning("python-whois no esta instalado; se omite la consulta WHOIS primaria")
        return None

    for attempt in range(1, attempts + 1):
        try:
            raw_result = _python_whois.whois(domain, timeout=timeout)
        except Exception as e:
            logger.debug(f"python-whois fallo para '{domain}' (intento {attempt}/{attempts}): {str(e)}")
            continue

        creation_date = getattr(raw_result, "creation_date", None) if raw_result else None
        fecha = _earliest_date(creation_date)
        if fecha:
            return {
                "creation_date": fecha,
                "registrar": _first_value(getattr(raw_result, "registrar", None)),
                "country": _first_value(getattr(raw_result, "country", None)),
                "dnssec": _first_value(getattr(raw_result, "dnssec", None)),
            }

    return None


def _raw_whois_query(server, domain, timeout=WHOIS_TIMEOUT_SECONDS, attempts=2):
    """
    Consulta WHOIS cruda por socket (puerto 43), sin depender del binario
    whois del sistema. Devuelve el texto crudo de la respuesta, o None si
    hubo cualquier error en todos los intentos.
    """
    for attempt in range(1, attempts + 1):
        try:
            with socket.create_connection((server, 43), timeout=timeout) as sock:
                sock.sendall((domain + "\r\n").encode("ascii", errors="ignore"))
                chunks = []
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
        except Exception as e:
            logger.debug(
                f"Consulta WHOIS cruda a '{server}' para '{domain}' fallo (intento {attempt}/{attempts}): {str(e)}"
            )
            continue
    return None


def _parse_raw_whois(text):
    """
    Extrae fecha de creacion / registrador / pais / dnssec de una
    respuesta WHOIS cruda con parseo laxo basado en regex (formato
    "Campo: valor" por linea, comun a la mayoria de registros). La fecha
    ya se devuelve formateada como 'YYYY-MM-DD'.
    """
    result = {}
    for field, pattern in _RAW_FIELD_PATTERNS.items():
        match = pattern.search(text)
        result[field] = match.group(1).strip() if match else None

    result["creation_date"] = _earliest_date(result.get("creation_date"))
    return result


def _earliest_date(creation_date):
    """
    Normaliza creation_date (puede venir como datetime, string, o una
    lista/tupla de cualquiera de esos -segun la fuente-) a un string
    'YYYY-MM-DD' con la fecha MAS ANTIGUA encontrada, o None si no hay
    nada utilizable.
    """
    if creation_date is None:
        return None

    candidates = creation_date if isinstance(creation_date, (list, tuple)) else [creation_date]

    dates = []
    for candidate in candidates:
        if isinstance(candidate, datetime):
            dates.append(candidate.replace(tzinfo=None))
        elif isinstance(candidate, str):
            match = _DATE_IN_STRING_RE.search(candidate)
            if match:
                try:
                    dates.append(datetime.strptime(match.group(1), "%Y-%m-%d"))
                except ValueError:
                    continue

    if not dates:
        return None

    return min(dates).strftime("%Y-%m-%d")


def _first_value(value):
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


# ---------------------------------------------------------------------------
# RDAP
# ---------------------------------------------------------------------------

class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Sigue redirecciones solo hacia https (nunca baja a http)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not str(newurl).lower().startswith("https://"):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_rdap_opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler)


def _http_get_json(url, timeout=_RDAP_TIMEOUT_SECONDS):
    """
    GET https que devuelve el JSON decodificado, o None ante cualquier
    error (red, timeout, HTTP 4xx/5xx, respuesta > 1 MB, JSON invalido).
    Solo acepta URLs https.
    """
    if not isinstance(url, str) or not url.lower().startswith("https://"):
        return None
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/rdap+json, application/json", "User-Agent": _RDAP_USER_AGENT},
    )
    try:
        # Esquema validado arriba: solo https.
        with _rdap_opener.open(request, timeout=timeout) as response:
            body = response.read(_RDAP_MAX_RESPONSE_BYTES + 1)
        if len(body) > _RDAP_MAX_RESPONSE_BYTES:
            logger.debug(f"Respuesta RDAP demasiado grande desde '{url}'")
            return None
        return json.loads(body.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        logger.debug(f"RDAP HTTP {e.code} para '{url}'")
    except Exception as e:
        logger.debug(f"Consulta RDAP a '{url}' fallo: {str(e)}")
    return None


def _get_rdap_bootstrap():
    """
    Devuelve la lista "services" del bootstrap DNS de IANA, cacheada 24 h.
    Si la descarga falla se conserva la copia anterior (si la hay) y no se
    reintenta hasta pasados _RDAP_BOOTSTRAP_RETRY_SECONDS.
    """
    now = time.time()
    cached = _rdap_bootstrap_cache.get("services")
    age = now - _rdap_bootstrap_cache.get("ts", 0.0)
    if cached is not None and age < _RDAP_BOOTSTRAP_TTL_SECONDS:
        return cached
    if cached is None and _rdap_bootstrap_cache.get("ts", 0.0) and age < _RDAP_BOOTSTRAP_RETRY_SECONDS:
        return None

    data = _http_get_json(_RDAP_BOOTSTRAP_URL)
    services = data.get("services") if isinstance(data, dict) else None
    if isinstance(services, list):
        _rdap_bootstrap_cache["services"] = services
        _rdap_bootstrap_cache["ts"] = now
        return services

    logger.warning("No se pudo obtener el bootstrap RDAP de IANA; se reintentara mas tarde")
    if cached is not None:
        # Copia vencida pero util: se reintenta la descarga en 5 minutos.
        _rdap_bootstrap_cache["ts"] = now - _RDAP_BOOTSTRAP_TTL_SECONDS + _RDAP_BOOTSTRAP_RETRY_SECONDS
        return cached
    _rdap_bootstrap_cache["ts"] = now
    return None


def _rdap_servers_for_tld(tld):
    services = _get_rdap_bootstrap()
    if not services:
        return []
    tld = tld.lower()
    for entry in services:
        if not isinstance(entry, (list, tuple)) or len(entry) < 2:
            continue
        tlds, urls = entry[0], entry[1]
        if isinstance(tlds, list) and tld in [str(t).lower() for t in tlds]:
            return [u for u in urls if isinstance(u, str) and u.lower().startswith("https://")]
    return []


def _query_rdap(domain):
    """
    Consulta RDAP del registro del TLD (servidor tomado del bootstrap de
    IANA). Devuelve un dict normalizado como el de WHOIS, o None.
    """
    tld = domain.rsplit(".", 1)[-1]
    for base_url in _rdap_servers_for_tld(tld):
        url = base_url.rstrip("/") + "/domain/" + urllib.parse.quote(domain, safe="")
        data = _http_get_json(url)
        if isinstance(data, dict):
            parsed = _parse_rdap_domain(data)
            if parsed.get("creation_date"):
                return parsed
    return None


def _parse_rdap_domain(data):
    """
    Extrae del JSON RDAP (RFC 9083): fecha del evento "registration",
    registrador (vCard "fn" de la entidad con rol registrar) y DNSSEC
    (secureDNS.delegationSigned). El pais del titular casi siempre viene
    redactado en RDAP, por eso no se toma.
    """
    registration_dates = [
        event.get("eventDate")
        for event in (data.get("events") or [])
        if isinstance(event, dict) and str(event.get("eventAction", "")).lower() == "registration"
    ]

    registrar = None
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict) or "registrar" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) > 3 and item[0] == "fn" and item[3]:
                    registrar = str(item[3])
                    break
        if registrar:
            break

    dnssec = None
    secure_dns = data.get("secureDNS")
    if isinstance(secure_dns, dict) and isinstance(secure_dns.get("delegationSigned"), bool):
        dnssec = "signedDelegation" if secure_dns["delegationSigned"] else "unsigned"

    return {
        "creation_date": _earliest_date([d for d in registration_dates if isinstance(d, str)]),
        "registrar": registrar,
        "country": None,
        "dnssec": dnssec,
    }
