"""
Mejora dic 2026: URL con restos de HTML ('</p>', '>', '>.', '&amp;').
En 114 analisis reales, 69 de 185 URL salian asi desde ioc_finder.
"""
import json
from io import BytesIO

import pytest

import iocs


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("https://www-x-test.com.2psd54l2p-test.com/?a=1&amp;b=2</p>", "https://www-x-test.com.2psd54l2p-test.com/?a=1&b=2"),
        ("https://click.envios-test.com/ls/click?upn=abc>", "https://click.envios-test.com/ls/click?upn=abc"),
        ("https://substack-test.com/p/abc>.", "https://substack-test.com/p/abc"),
        ("https://x-test.com/a?b=1&amp;amp;c=2&gt;", "https://x-test.com/a?b=1&c=2"),
        ('https://x-test.com/a"onclick', "https://x-test.com/a"),
        ("https://x-test.com/a b", "https://x-test.com/a"),
        ("https://x-test.com/ruta.", "https://x-test.com/ruta"),
        ("https://x-test.com/ruta,;:!?", "https://x-test.com/ruta"),
        ("https://es.wikipedia-test.org/wiki/Foo_(bar)", "https://es.wikipedia-test.org/wiki/Foo_(bar)"),
        ("https://x-test.com/a)", "https://x-test.com/a"),
        ("https://x-test.com/#frag", "https://x-test.com/#frag"),
        ("https://x-test.com/limpia?a=1&b=2", "https://x-test.com/limpia?a=1&b=2"),
    ],
)
def test_clean_url(raw, expected):
    assert iocs.clean_url(raw) == expected


def test_clean_urls_dedupes_and_drops_empty():
    urls = {"https://x-test.com/a</p>", "https://x-test.com/a", "<p>", ""}
    assert iocs.clean_urls(urls) == ["https://x-test.com/a"]


def test_clean_url_non_string():
    assert iocs.clean_url(None) == ""


def test_analyze_email_html_body_returns_clean_urls(client, api_key, fixtures_dir):
    content = (fixtures_dir / "sample_html_urls.eml").read_bytes()
    response = client.post(
        "/api/v1/analyze_email",
        data={"email_file": (BytesIO(content), "sample_html_urls.eml")},
        headers={"X-API-Key": api_key},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    urls = json.loads(response.data)["data"]["findings"]["network_indicators"]["urls"]
    assert "https://www-banco-test.ejemplo-phish-test.com/?a=1&b=2" in urls
    assert "https://click.ejemplo-envios-test.com/ls/click?upn=abc" in urls
    assert "https://ejemplo-dominio-test.com/promo" in urls
    for url in urls:
        assert not any(basura in url for basura in ("<", ">", "&amp;", '"', " "))
