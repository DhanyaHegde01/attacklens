from attacklens.scanner.secrets import scan_content_for_secrets


def test_detects_aws_access_key():
    body = "const key = 'AKIAIOSFODNN7EXAMPLE'; // demo"
    findings = scan_content_for_secrets("https://x/app.js", body)
    assert any(f.id == "secret.aws_access_key" for f in findings)


def test_detects_google_api_key():
    body = "apiKey: 'AIzaSyA-abcdefghijklmnopqrstuvwxyz01234'"
    findings = scan_content_for_secrets("https://x/app.js", body)
    assert any(f.id == "secret.google_api_key" for f in findings)


def test_detects_stripe_live_key():
    fake_key = "sk_" + "live_abcdef0123456789abcdef01"
    body = f"STRIPE = '{fake_key}'"
    findings = scan_content_for_secrets("https://x/app.js", body)
    assert any(f.id == "secret.stripe_live" for f in findings)


def test_detects_github_pat():
    fake_pat = "ghp" + "_abcdefghijklmnopqrstuvwxyz0123456789"
    body = f"TOKEN = '{fake_pat}'"
    findings = scan_content_for_secrets("https://x/app.js", body)
    assert any(f.id == "secret.github_pat" for f in findings)


def test_detects_private_key_block():
    body = "-----BEGIN RSA PRIVATE KEY-----\nMIIC..."
    findings = scan_content_for_secrets("https://x/app.js", body)
    assert any(f.id == "secret.private_key" for f in findings)


def test_no_false_positive_on_placeholder():
    body = "const KEY = 'YOUR_API_KEY_HERE';"
    findings = scan_content_for_secrets("https://x/app.js", body)
    assert not any(f.id.startswith("secret.") for f in findings)


def test_evidence_is_redacted():
    body = "AWS_KEY=AKIAIOSFODNN7EXAMPLE"
    findings = scan_content_for_secrets("https://x/app.js", body)
    assert findings
    for f in findings:
        assert "AKIAIOSFODNN7EXAMPLE" not in (f.evidence or "")
        assert "..." in (f.evidence or "")


def test_dedupe_within_same_content():
    body = "AKIAIOSFODNN7EXAMPLE\nAKIAIOSFODNN7EXAMPLE\nAKIAIOSFODNN7EXAMPLE"
    findings = scan_content_for_secrets("https://x/app.js", body)
    aws = [f for f in findings if f.id == "secret.aws_access_key"]
    assert len(aws) == 1
