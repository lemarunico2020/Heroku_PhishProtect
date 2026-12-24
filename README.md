# PhishProtect API

PhishProtect es una API de análisis de correos electrónicos que extrae indicadores de compromiso (IOCs) de archivos EML y MSG para ayudar en la identificación y análisis rápido de posibles amenazas de phishing.

## Descripción

PhishProtect ofrece un servicio completo para el análisis forense de correos electrónicos sospechosos, permitiendo a los analistas de seguridad identificar rápidamente posibles amenazas. La API procesa archivos EML y MSG y extrae automáticamente diversos indicadores de compromiso, como:

- **Indicadores de red**: Dominios, direcciones IP, URLs y direcciones de correo electrónico
- **Indicadores de archivo**: Hashes (MD5, SHA1, SHA256, SHA512) y rutas de archivos

El servicio está diseñado para integrarse fácilmente en flujos de trabajo de respuesta a incidentes y soluciones SOAR (Security Orchestration, Automation and Response).

## Características

- ✅ **Análisis de archivos EML y MSG**: Procesa correos electrónicos en formato EML y MSG (Microsoft Outlook).
- ✅ **Extracción de IOCs**: Identifica automáticamente indicadores de compromiso.
- ✅ **Procesamiento robusto**: Maneja múltiples codificaciones y formatos de email.
- ✅ **Filtrado inteligente**: Elimina falsos positivos como direcciones de destinatarios.
- ✅ **Resultados estructurados**: Proporciona datos en formato JSON para fácil integración.
- ✅ **API RESTful**: Integración sencilla con otras herramientas y plataformas.
- ✅ **Análisis de adjuntos**: Extrae y calcula hashes de archivos adjuntos.
- ✅ **Detección automática de formato**: Detecta si el archivo es EML o MSG aunque no tenga la extensión correcta.
- ✅ **Soporte de IOCs defangueados**: Reconoce indicadores ofuscados manualmente (`hxxp://`, `dominio[.]com`, `actor[at]dominio.com`) y los normaliza antes de extraerlos.
- ✅ **Allowlist configurable**: Dominios y correos propios o de confianza definidos en `config/allowlist_domains.txt` y `config/allowlist_emails.txt` nunca se reportan como IOC.
- ✅ **IP de origen probable**: `data.cabeceras_email.originating_ip_guess` expone la primera IP pública encontrada recorriendo la cadena `Received` desde el salto más cercano al origen, excluyendo rangos privados/reservados/loopback/multicast.
- ✅ **Búsqueda de IOCs en adjuntos de texto**: el texto visible de adjuntos `.txt`/`.html` (por debajo del límite de tamaño de adjunto) también se analiza en busca de IOCs. El HTML se procesa solo con `html.parser` (sin renderizar, sin resolver recursos externos) para extraer texto visible de forma segura.
- ✅ **Búsqueda de IOCs en adjuntos PDF**: el texto de adjuntos `.pdf` (primeras 20 páginas, con timeout de 5s por adjunto en plataformas Unix) también se analiza en busca de IOCs. Un PDF corrupto o que exceda el timeout no interrumpe el análisis del correo.
- ✅ **Edad del dominio remitente**: `data.info_dominio_remitente` trae la fecha de creación del dominio registrable del remitente, consultada por WHOIS y, si WHOIS no la trae, por RDAP (ver [Dominio del remitente](#dominio-del-remitente-whois--rdap)).
- ✅ **URL limpias**: las URL extraídas de cuerpos HTML se entregan sin restos de etiquetas ni entidades (`</p>`, `>`, `&amp;`, puntuación final).

## Requisitos

- Python 3.11.5+ (la imagen de producción usa `python:3.12-slim`; `soupsieve` 4 exige 3.11.5 o superior y `dnspython` 2.9, 3.11 o superior)
- Flask 3.1.0+
- IOC Finder 7.3.0+
- Python-dateutil
- Email-validator
- Extract-msg (para archivos MSG)
- BeautifulSoup4 (para extracción de texto de adjuntos HTML)
- Pypdf 7 (para extracción de texto de adjuntos PDF)
- Python-whois y publicsuffixlist (para la edad del dominio remitente)
- Gunicorn (para producción)

Las versiones exactas, incluidas todas las dependencias transitivas, están en `requirements.txt`.

**Salida a internet que necesita el servicio** (para `info_dominio_remitente`): puerto 43/TCP hacia los servidores WHOIS de cada registro, y HTTPS hacia `data.iana.org` y los servidores RDAP de cada TLD. Si están bloqueados, el análisis no falla: esos campos vuelven vacíos (`whois_ok: false`).

## Instalación y Despliegue

PhishProtect es una API independiente, dockerizada, sin dependencia de ninguna plataforma en particular. El método soportado es Docker (directo o vía EasyPanel).

### Opción 1: Docker / EasyPanel (recomendado para producción)

`docker build .` produce una imagen productiva (usuario no-root, basada en `python:3.12-slim`).

**Tamaño de la imagen:** `requirements.txt` se instala con `pip install --no-deps` a propósito. `d8s-math`/`d8s-strings` (dependencias de `ioc-finder`) declaran `sympy`, `mpmath`, `hypothesis` y `d8s-hypothesis` como requeridas, pero el código real de `ioc-finder` nunca las importa (verificado end-to-end, incluido el parseo de un `.msg` real). Excluirlas reduce el tamaño instalado en ~55% (~112MB → ~51MB). Si agregás una dependencia nueva a `requirements.txt`, agregala de forma explícita (con sus propias transitivas, generadas desde un `pip install` limpio sin `--no-deps`): con `--no-deps` pip no las resuelve solo, y si falta alguna el contenedor arranca pero el worker de gunicorn falla con un `ImportError` (no se detecta en el build, solo al arrancar).

**Local, con Docker directamente:**

```bash
docker build -t phishprotect:test .
docker run -e PHISHPROTECT_API_KEY=tu-api-key -p 5001:5001 phishprotect:test
curl -X POST -F "email_file=@tests/fixtures/sample_phishing.eml" -H "X-API-Key: tu-api-key" http://localhost:5001/api/v1/analyze_email
```

**Local, con `docker-compose.yml` (un solo comando):**

```bash
PHISHPROTECT_API_KEY=tu-api-key docker compose up --build
```

**En EasyPanel:**

1. Crear un proyecto y, dentro de él, un servicio nuevo de tipo **"App"**.
2. Como fuente, elegir **GitHub**, autorizar la cuenta si hace falta, y seleccionar este repositorio y la rama `main` (ruta de compilación `/`, la raíz del repo).
3. En la sección **"Compilación"**, elegir el método **"Dockerfile"** (no Nixpacks/Buildpacks/Railpack) e indicar la ruta `Dockerfile` (relativa a la raíz).
4. Configurar las variables de entorno requeridas (ver tabla abajo) en la pestaña **"Entorno"** — **nunca** se hardcodean en el `Dockerfile` ni en la imagen, se inyectan en tiempo de ejecución. Tras guardarlas hay que **redesplegar** para que gunicorn las tome (se leen al arrancar, no en caliente).
5. En la pestaña **"Dominios"**, al asociar el dominio/subdominio, configurar el **puerto de destino** al mismo valor de `PORT` (`5001` si no se cambió — EasyPanel suele proponer `80` por defecto, hay que cambiarlo).
6. Si EasyPanel pide una ruta de healthcheck HTTP aparte, usar `/` (no requiere API Key). El Dockerfile ya incluye un `HEALTHCHECK` propio sobre esa misma ruta. **Nunca** usar `/api/v1/check_auth` como healthcheck público: exige la API Key real y la expondría en la configuración de infraestructura.
7. Lanzar el deploy. Si el contenedor no llega a levantar, revisar los **logs de build** (compilación de la imagen) por separado de los **logs de runtime/Registros** (arranque de gunicorn) — son pestañas distintas y los errores de cada etapa son muy diferentes entre sí (un build en verde no garantiza que el contenedor arranque).

| Variable | Requerida | Descripción | Valor por defecto |
|---|---|---|---|
| `PHISHPROTECT_API_KEY` | Sí | API Key que deben presentar los clientes | *(ninguno — sin definirla, la app arranca con una key de desarrollo insegura y lo advierte en el log)* |
| `PORT` | No | Puerto en el que escucha gunicorn dentro del contenedor | `5001` |
| `LOG_LEVEL` | No | Nivel de logging (`DEBUG`/`INFO`/`WARNING`/`ERROR`/`CRITICAL`) | `INFO` |
| `MAX_FILE_SIZE_MB` / `MAX_CONTENT_SIZE_MB` / `MAX_ATTACHMENT_SIZE_MB` | No | Límites de tamaño (ver sección Requisitos) | `18` / `2` / `10` |
| `ALLOWLIST_DOMAINS_PATH` / `ALLOWLIST_EMAILS_PATH` | No | Rutas a los archivos de allowlist | `config/allowlist_domains.txt` / `config/allowlist_emails.txt` |
| `WEB_CONCURRENCY` / `GUNICORN_THREADS` / `GUNICORN_TIMEOUT` | No | Tuning de gunicorn (ver sección "Configuración de gunicorn") | `2` / `2` / `60` |

El `.dockerignore` excluye del build todo lo que no hace falta en runtime (`.git/`, `tests/`, `docs/`, logs, entornos virtuales, `.env` local, etc.); el directorio `config/` sí se incluye porque de ahí se leen los archivos de allowlist.

### Opción 2: Instalación local (desarrollo)

```bash
# Clonar el repositorio
git clone https://github.com/lemarunico2020/Heroku_PhishProtect.git
cd Heroku_PhishProtect

# Crear entorno virtual
python -m venv venv
source venv/bin/activate  # En Windows: venv\Scripts\activate

# Instalar dependencias (igual que la imagen de producción)
pip install --no-deps -r requirements.txt

# Ejecutar la aplicación
python app.py
```

**Pruebas y auditoría** (las pruebas nunca salen a la red: WHOIS y RDAP están simulados):

```bash
pip install -r requirements-dev.txt
pytest -q
bandit -q -r . -x ./tests
pip-audit -r requirements.txt --no-deps --disable-pip
```

## Estructura del proyecto

Desde HU-12, el código está organizado en módulos según responsabilidad (antes vivía todo en un único `app.py`):

```
app.py               # Punto de entrada: crea la app Flask y registra el blueprint de rutas
settings.py           # Configuración: logging, API Key, límites de tamaño, allowlist
responses.py          # Helpers de formato de respuesta HTTP/JSON
auth.py               # Decorador require_api_key (hmac.compare_digest)
iocs.py                # Búsqueda/filtrado/estructuración de IOCs, limpieza de URL y ensamblado del resultado final
whois_lookup.py        # Dominio registrable (Public Suffix List) y fecha de creación por WHOIS/RDAP
routes.py             # Endpoints Flask (Blueprint)
parsers/
  eml.py               # Parseo y análisis de archivos EML
  msg.py               # Parseo y análisis de archivos MSG (Outlook)
  attachments.py        # Extracción de texto de adjuntos TXT/HTML/PDF (compartido entre eml.py y msg.py)
config/                # Archivos de configuración en texto plano (allowlist_domains.txt, allowlist_emails.txt) — NO es un paquete Python
tests/                 # Suite de pytest
Dockerfile              # Imagen productiva (HU-13)
.dockerignore
docker-compose.yml     # Opcional, para levantar el servicio localmente en un solo comando
```

**Nota de nombres:** el módulo de configuración se llama `settings.py` y no `config.py` para evitar la colisión con el directorio `config/` ya existente (los archivos de texto plano de la allowlist de HU-03). Python resuelve esa colisión de forma determinista, pero es una fuente de confusión evitable.

## Uso

### Verificar la API Key

```bash
curl -H "X-API-Key: tu-api-key" https://tu-dominio.com/api/v1/check_auth
```

```json
{
  "status": "success",
  "timestamp": "2026-08-15T20:56:23.256137+00:00",
  "version": "1.1",
  "data": { "message": "API Key válida" }
}
```

### Analizar un correo

La API ofrece un endpoint principal para el análisis de archivos EML o MSG (detecta el formato automáticamente):

```
POST /api/v1/analyze_email
```

(También existen `/api/v1/analyze_eml` y `/api/v1/analyze_msg` como endpoints legacy, que exigen el formato correspondiente.)

#### Ejemplo de solicitud con cURL:

```bash
curl -X POST -F "email_file=@correo_sospechoso.eml" -H "X-API-Key: tu-api-key" https://tu-dominio.com/api/v1/analyze_email
```

#### Ejemplo de respuesta (esquema completo actual):

```json
{
  "status": "success",
  "timestamp": "2026-08-15T20:58:35.523181Z",
  "version": "1.1",
  "data": {
    "analysis_metadata": {
      "analysis_id": "IOC-20260815-205835-522",
      "analysis_timestamp": "2026-08-15T20:58:35.522259Z",
      "file_analyzed": "/tmp/tmp22n67fs4.eml",
      "file_type": "eml"
    },
    "email_metadata": {
      "from": "remitente@dominio-sospechoso.com",
      "to": "destinatario@empresa.com",
      "destinatarios": {
        "para": ["destinatario@empresa.com"],
        "cc": [],
        "cco": [],
        "delivered_to": [],
        "todos": ["destinatario@empresa.com"]
      },
      "subject": "Actualización de seguridad urgente",
      "date": "2026-08-15T10:15:30+00:00",
      "body_extracted": true,
      "body": "Contenido del correo...",
      "attachments": [
        { "filename": "documento.pdf", "content_type": "application/pdf", "size": 12345,
          "hashes": { "md5": "...", "sha1": "...", "sha256": "..." } }
      ],
      "authentication": { "spf": "FAIL", "dkim": "FAIL", "dmarc": "FAIL" }
    },
    "cabeceras_email": {
      "return_path": "<bounce@dominio-sospechoso.com>",
      "reply_to": "actor-malicioso@dominio-sospechoso.com",
      "x_originating_ip": "[203.0.113.10]",
      "x_mailer": null,
      "received_chain": ["from mx1.dominio-sospechoso.com ..."],
      "authentication_results": "spf=fail ...",
      "originating_ip_guess": "203.0.113.10"
    },
    "info_dominio_remitente": {
      "dominio_remitente": "dominio-sospechoso.com",
      "origen_dominio": "from",
      "fecha_creacion_dominio": "2025-09-04",
      "dominio_registrado_en": "Registrador Ejemplo, Inc.",
      "pais": "US",
      "dnssec": "unsigned",
      "estado_bloqueado": null,
      "whois_ok": true,
      "fuente_fecha": "whois"
    },
    "findings": {
      "network_indicators": {
        "domains": ["dominio-malicioso.com", "servidor-c2.net"],
        "ipv4": ["192.168.1.1"],
        "ipv6": [],
        "urls": ["https://dominio-malicioso.com/payload.php"],
        "email_addresses": ["actor-malicioso@dominio-sospechoso.com"],
        "asns": [],
        "cidr_ranges": []
      },
      "file_indicators": {
        "md5_hashes": ["5d41402abc4b2a76b9719d911017c592"],
        "sha1_hashes": [],
        "sha256_hashes": [],
        "sha512_hashes": [],
        "file_paths": []
      },
      "system_indicators": {
        "registry_keys": [],
        "mac_addresses": [],
        "user_agents": []
      }
    }
  }
}
```

`originating_ip_guess`, `cabeceras_email`, `info_dominio_remitente` (y dentro de él `origen_dominio` y `fuente_fecha`, agregados en diciembre de 2026) y los campos de `findings` distintos de `domains`/`ipv4`/`urls`/`email_addresses`/`md5_hashes`/`sha256_hashes` son adiciones incrementales al contrato original — nunca se elimina ni renombra una clave existente (ver [docs/sprints-historias-usuario.md](docs/sprints-historias-usuario.md), restricción no negociable de todas las HU).

## Destinatarios originales

`email_metadata.destinatarios` trae a quiénes iba el correo analizado, separados por tipo, como listas de direcciones en minúscula, sin nombre visible y sin repetir:

| Campo | Origen en .eml | Origen en .msg |
|-------|----------------|----------------|
| `para` | Cabecera `To` | Destinatarios de tipo Para |
| `cc` | Cabecera `Cc` | Destinatarios de tipo CC |
| `cco` | Cabecera `Bcc` (casi nunca llega en un correo recibido) | Destinatarios de tipo CCO |
| `delivered_to` | `Delivered-To` y `X-Original-To` | Las mismas cabeceras, si el .msg trae las cabeceras de transporte |
| `todos` | Unión de los cuatro anteriores, en ese orden | Igual |

- Las comas dentro del nombre (`"Pérez, Ana" <ana@empresa.com>`) se respetan.
- `delivered_to` sirve cuando el correo llegó por copia oculta o por una lista de distribución: dice qué buzón lo recibió de verdad.
- Quien **reporta** el correo a PhishProtect no está aquí: puede ser distinto del destinatario original y lo agrega el flujo de n8n (`reportado_por`).
- El campo `to` de siempre no cambia (texto tal como venía), por compatibilidad.

## Dominio del remitente (WHOIS / RDAP)

`data.info_dominio_remitente` informa la edad del dominio del remitente (un dominio recién creado es una señal de phishing). Así se calcula:

1. **Dominio**: se toma la dirección del `From`. Si viene sin dirección (por ejemplo `"monkey.org" <>`), se usa el `Return-Path` y luego el `Sender`; si ninguno trae dominio, `dominio_remitente` es `null`. No se usa la cadena `Received`: el nombre que anuncia el servidor lo pone quien envía y suele ser el del proveedor de envío. `origen_dominio` indica de qué cabecera salió (`from`, `return_path`, `sender` o `null`).
2. **Dominio registrable**: se calcula con la Public Suffix List (sección ICANN, paquete `publicsuffixlist`, lista empaquetada y fija con la versión del paquete). Ejemplos: `mail.empresa.com.tr` → `empresa.com.tr`, `sea.chrysalis.com.co` → `chrysalis.com.co`. Para actualizar la lista se sube la versión del paquete.
3. **Fecha de creación**, en este orden, hasta obtenerla:
   - WHOIS con `python-whois` (2 intentos, 5 s cada uno);
   - para `.co` y sus subdominios (`.com.co`, `.edu.co`...), WHOIS directo a `whois.registry.co`;
   - RDAP: el servidor del TLD se toma del bootstrap oficial de IANA (`https://data.iana.org/rdap/dns.json`, en caché 24 h; si falla, se reintenta a los 5 min) y la fecha es el evento `registration`. Solo HTTPS, respuesta de hasta 1 MB, sin pasar por `rdap.org`.
4. `fuente_fecha` dice de dónde salió la fecha (`whois`, `rdap` o `ninguna`). `whois_ok` es `true` cuando hay fecha, sea cual sea la fuente.

El resultado se guarda en caché 24 h por dominio (en memoria de cada worker). Una falla de WHOIS o RDAP nunca interrumpe el análisis del correo: los campos vuelven en `null` y `whois_ok: false`. En el peor caso la consulta suma unos 25 s a la primera solicitud de un dominio nuevo, por debajo del `GUNICORN_TIMEOUT` por defecto (60 s).

Límites conocidos: `.co`, `.it` y `.jp` no tienen RDAP (para ellos solo cuenta WHOIS); `.au` publica el dominio por RDAP pero sin fecha de registro; `.es` no tiene RDAP; un dominio dado de baja no tiene fecha en ninguna fuente.

## Página principal

`GET /` (sin autenticación) devuelve una página HTML informativa con la lista de endpoints disponibles y cómo autenticarse — útil como página de estado/healthcheck rápido, pero **no** es un formulario interactivo para subir y analizar correos desde el navegador (el análisis siempre se hace vía la API, con `curl`, Postman, n8n, etc.).

## Formatos soportados

La API soporta los siguientes formatos de correo electrónico:

- EML: Formato estándar de correo electrónico
- MSG: Formato de Microsoft Outlook

## Logging

El nivel de logging es configurable vía la variable de entorno `LOG_LEVEL` (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). Por defecto es `INFO` (antes era `DEBUG` de forma fija), para no volcar en `ioc_finder.log` cabeceras completas ni contenido decodificado en producción. Un valor no reconocido cae a `INFO` sin interrumpir el arranque del servicio.

Ningún log de nivel `INFO` o superior contiene el valor de la API Key ni el cuerpo completo del correo analizado.

```bash
LOG_LEVEL=DEBUG python app.py  # diagnóstico puntual con detalle completo
```

## Allowlist de dominios y correos de confianza

Para reducir falsos positivos, la API excluye de los IOCs cualquier dominio o correo presente en:

- `config/allowlist_domains.txt` — un dominio por línea
- `config/allowlist_emails.txt` — un correo por línea

Ambos archivos admiten comentarios con `#` y líneas vacías. Se cargan una única vez al iniciar el servicio (reiniciar la app para reflejar cambios). Si no existen, la API funciona igual que hoy (allowlist vacía, sin errores).

Las rutas son configurables vía variables de entorno:

| Variable | Descripción | Valor por defecto |
|---|---|---|
| `ALLOWLIST_DOMAINS_PATH` | Ruta al archivo de dominios permitidos | `config/allowlist_domains.txt` |
| `ALLOWLIST_EMAILS_PATH` | Ruta al archivo de correos permitidos | `config/allowlist_emails.txt` |

## Configuración de gunicorn (producción)

El comando de arranque en producción (`CMD` del `Dockerfile`) es configurable vía variables de entorno, sin tocar código:

```
gunicorn -w ${WEB_CONCURRENCY:-2} --threads ${GUNICORN_THREADS:-2} -k gthread --timeout ${GUNICORN_TIMEOUT:-60} -b 0.0.0.0:${PORT:-5001} app:app
```

| Variable | Descripción | Valor por defecto |
|---|---|---|
| `WEB_CONCURRENCY` | Número de workers (procesos) de gunicorn | `2` |
| `GUNICORN_THREADS` | Threads por worker (worker tipo `gthread`) | `2` |
| `GUNICORN_TIMEOUT` | Segundos antes de reciclar un worker con una request colgada | `60` |

**Valores recomendados según CPU disponible:** cada worker es un proceso Python completo (memoria propia); cada thread comparte esa memoria. El análisis de EML/MSG es mayormente I/O-bound (lectura del archivo, parseo de MIME/HTML/PDF) con picos cortos de CPU (hashing, regex de IOCs), por lo que conviene priorizar threads sobre workers frente al clásico `2×núcleos+1` de gunicorn (pensado para un solo hilo por worker):

- `WEB_CONCURRENCY` ≈ número de núcleos disponibles (ajustar a la baja si la memoria es el límite).
- `GUNICORN_THREADS` entre 2 y 4.
- `GUNICORN_TIMEOUT` en 60 (o más, si se esperan archivos grandes/lentos de analizar) — nunca `0` (deshabilita el timeout y permite que una request colgada bloquee un worker indefinidamente).

El `--timeout` explícito es en sí mismo una mitigación de disponibilidad: sin él, una solicitud diseñada para colgarse (o un archivo anómalamente lento de parsear) podría agotar todos los workers. Si se despliega detrás de un proxy (EasyPanel, un load balancer, etc.) que imponga su propio límite de tamaño de body, confirmar que sea igual o menor a `MAX_FILE_SIZE_MB` para que una solicitud excesivamente grande se rechace antes de llegar a gunicorn.

## Seguridad

Este servicio está diseñado para análisis de seguridad. Ten en cuenta:

- No procesa el contenido de archivos adjuntos potencialmente maliciosos.
- No ejecuta código contenido en los correos electrónicos.
- Elimina los archivos temporales después del análisis.
- Implementa logs detallados para auditoría.

### Dependencias y auditoría

Las dependencias se auditan con `pip-audit` y el código con `bandit`. Última auditoría: 2026-12-23. Ese día se actualizaron `dnspython` 2.7.0 → 2.9.2, `pypdf` 6.16.1 → 7.4.2, `soupsieve` 2.9.2 → 4.1.6 y `Werkzeug` 3.1.6 → 3.1.9 para cerrar 34 vulnerabilidades publicadas; después de eso `pip-audit` solo reporta el riesgo aceptado de abajo.

### Riesgos de dependencias aceptados

- **`d8s-lists==0.8.0`** aparece en `pip-audit` bajo el advisory `PYSEC-2022-43027`, sin versión corregida disponible (el advisory cubre todas las versiones publicadas, sin un evento de "fixed" registrado). El backdoor real que originó el advisory estaba en una dependencia con otro nombre, `democritus-dicts` v0.1.0 (el proyecto completo se renombró de `democritus-*` a `d8s-*` tras el incidente). Se verificó que **ningún paquete `democritus-*` está presente** en el árbol de dependencias instalado, y que `d8s-lists` depende de `d8s-dicts` (el paquete renombrado, no el comprometido). Se acepta como riesgo residual, revisado el 2026-08-13 y de nuevo el 2026-12-23; se re-evalúa si `ioc-finder` deja de depender de `d8s-lists` en una futura versión.

## Contribuir

Las contribuciones son bienvenidas. Para contribuir:

1. Haz un fork del repositorio
2. Crea una nueva rama (`git checkout -b feature/nueva-caracteristica`)
3. Realiza tus cambios
4. Ejecuta las pruebas
5. Haz commit de tus cambios (`git commit -am 'Añadir nueva característica'`)
6. Haz push a la rama (`git push origin feature/nueva-caracteristica`)
7. Crea un nuevo Pull Request

## Licencia

Este proyecto está licenciado bajo la Licencia MIT - ver el archivo [LICENSE](LICENSE) para más detalles.

## Contacto

Para preguntas o soporte, por favor abre un issue en este repositorio.
