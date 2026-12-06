import pytest
from linkshield.features import FEATURE_ORDER, extract_features, feature_vector, normalize_url
from linkshield.risk import analyze_url, level

@pytest.mark.parametrize("url", ["github.com", "https://example.org", "https://example.org/path?a=1"])
def test_feature_vector(url):
    features = extract_features(url)
    assert len(feature_vector(url)) == len(FEATURE_ORDER)
    assert all(name in features for name in FEATURE_ORDER)

def test_normalization():
    assert normalize_url("  example.org  ") == "http://example.org"

@pytest.mark.parametrize("url", ["javascript:alert(1)", "data:text/plain,example", "file:///tmp/example", "vbscript:example"])
def test_dangerous_schemes(url):
    report = analyze_url(url, online=False)
    assert report["features"]["dangerous_scheme"] == 1
    assert report["risk_level"] == "Critical"

def test_user_report_overrides_trust():
    report = analyze_url("https://github.com/", online=False, user_reported=True)
    assert report["risk_percent"] >= 75
    assert not report["trusted_domain_confidence"]

def test_trusted_host_is_not_suffix_match():
    assert extract_features("https://github.com.example.org")["trusted_registered_domain"] == 0

def test_domain_mismatch():
    assert extract_features("https://example.org/?domain=other.example")["domain_param_mismatch"] == 1

def test_report_shape():
    result = analyze_url("https://example.org", online=False)
    assert 0 <= result["risk_percent"] <= 100
    assert result["findings"]
    assert result["risk_level"] in {"Low", "Medium", "High", "Critical"}

@pytest.mark.parametrize(("score", "expected"), [(0, "Low"), (.35, "Medium"), (.60, "High"), (.80, "Critical")])
def test_thresholds(score, expected):
    assert level(score) == expected
