import httpx
import pytest
import respx

from attacklens.scanner.headers import scan_security_headers


@pytest.mark.asyncio
@respx.mock
async def test_flags_all_missing_headers_on_empty_response():
    respx.get("https://example.com").mock(
        return_value=httpx.Response(200, headers={})
    )
    findings = await scan_security_headers("https://example.com")
    ids = {f.id for f in findings}
    assert "header.missing_hsts" in ids
    assert "header.missing_csp" in ids
    assert "header.missing_xcto" in ids
    assert "header.missing_xfo" in ids


@pytest.mark.asyncio
@respx.mock
async def test_does_not_flag_present_hsts():
    respx.get("https://secure.example.com").mock(
        return_value=httpx.Response(
            200,
            headers={
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=()",
            },
        )
    )
    findings = await scan_security_headers("https://secure.example.com")
    ids = {f.id for f in findings}
    assert "header.missing_hsts" not in ids
    assert "header.missing_csp" not in ids


@pytest.mark.asyncio
@respx.mock
async def test_flags_short_hsts_max_age():
    respx.get("https://example.com").mock(
        return_value=httpx.Response(200, headers={"Strict-Transport-Security": "max-age=60"})
    )
    findings = await scan_security_headers("https://example.com")
    ids = {f.id for f in findings}
    assert "header.hsts_short_max_age" in ids


@pytest.mark.asyncio
@respx.mock
async def test_flags_information_disclosure_headers():
    respx.get("https://example.com").mock(
        return_value=httpx.Response(
            200,
            headers={"Server": "Apache/2.2.15", "X-Powered-By": "PHP/5.4.16"},
        )
    )
    findings = await scan_security_headers("https://example.com")
    ids = {f.id for f in findings}
    assert "header.server_banner" in ids
    assert "header.powered_by_banner" in ids
