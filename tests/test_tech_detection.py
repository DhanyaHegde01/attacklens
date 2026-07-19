from attacklens.scanner.tech_detection import detect_software


def test_detects_server_header_with_version():
    software = detect_software({"Server": "nginx/1.14.0"}, "", "https://x")
    assert any(s.name == "nginx" and s.version == "1.14.0" for s in software)


def test_detects_server_header_without_version():
    software = detect_software({"Server": "cloudflare"}, "", "https://x")
    assert any(s.name == "cloudflare" and s.version is None for s in software)


def test_detects_x_powered_by():
    software = detect_software({"X-Powered-By": "PHP/7.4.3"}, "", "https://x")
    assert any(s.name == "php" and s.version == "7.4.3" for s in software)


def test_detects_meta_generator_wordpress():
    html = '<html><head><meta name="generator" content="WordPress 5.8.3" /></head></html>'
    software = detect_software({}, html, "https://x")
    assert any(s.name == "wordpress" and s.version == "5.8.3" for s in software)


def test_detects_meta_generator_drupal():
    html = '<meta name="generator" content="Drupal 9 (https://www.drupal.org)">'
    software = detect_software({}, html, "https://x")
    assert any(s.name == "drupal" for s in software)


def test_detects_jquery_from_script_src():
    html = '<html><body><script src="/static/js/jquery-3.4.1.min.js"></script></body></html>'
    software = detect_software({}, html, "https://x")
    assert any(s.name == "jquery" and s.version == "3.4.1" for s in software)


def test_detects_bootstrap_from_script_src():
    html = '<script src="//cdn/bootstrap-4.5.2.min.js"></script>'
    software = detect_software({}, html, "https://x")
    assert any(s.name == "bootstrap" and s.version == "4.5.2" for s in software)


def test_no_detection_on_generic_html():
    html = "<html><body><h1>Hello</h1></body></html>"
    software = detect_software({}, html, "https://x")
    assert software == []


def test_dedupes_same_library_same_version():
    html = (
        '<script src="/a/jquery-3.4.1.js"></script>'
        '<script src="/b/jquery-3.4.1.min.js"></script>'
    )
    software = detect_software({}, html, "https://x")
    jquery_hits = [s for s in software if s.name == "jquery" and s.version == "3.4.1"]
    assert len(jquery_hits) == 1


def test_evidence_is_populated():
    software = detect_software({"Server": "nginx/1.14.0"}, "", "https://x")
    server_hits = [s for s in software if s.name == "nginx"]
    assert server_hits and server_hits[0].evidence
