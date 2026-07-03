import pytest
from backend.lists import parse_list_line

@pytest.mark.parametrize("line,expected_domain,expected_whitelist", [
    # Basic AdGuard whitelist rules
    ("@@||example.com^", "example.com", True),
    ("@@||google.com^", "google.com", True),
    ("@@||invalid_domain^", None, False), # Invalid domain

    # Basic AdGuard block rules
    ("||example.com^", "example.com", False),
    ("||ads.google.com^", "ads.google.com", False),
    ("||invalid_domain^", None, False), # Invalid domain

    # Hosts format
    ("127.0.0.1 badsite.com", "badsite.com", False),
    ("0.0.0.0 tracker.com", "tracker.com", False),
    ("::1 ipv6bad.com", "ipv6bad.com", False),
    (":: ipv6bad2.com", "ipv6bad2.com", False),
    ("127.0.0.1 invalid_domain", None, False), # Invalid domain
    ("1.2.3.4 not-in-whitelist.com", None, False), # Not an allowed IP
    ("127.0.0.1", "127.0.0.1", False), # Valid simple domain per regex
    ("0.0.0.0 badsite.com # extra comments", "badsite.com", False),

    # Simple domains
    ("simple-domain.com", "simple-domain.com", False),
    ("invalid_domain", None, False),

    # Edge cases - comments
    ("badsite.com # this is a comment", "badsite.com", False),
    ("badsite.com ; this is a comment", "badsite.com", False),
    ("127.0.0.1 badsite.com # comment", "badsite.com", False),
    ("# pure comment line", None, False),
    ("; pure comment line", None, False),
    ("! comment", None, False),

    # Invalid or empty lines
    ("", None, False),
    ("   ", None, False),
    ("[Adblock Plus 2.0]", None, False),

    # Empty after parsing comments
    (" # comment", None, False),
    (" ; comment", None, False),

    # Invalid domains according to DOMAIN_REGEX
    ("-invaliddomain.com", None, False),
    ("invaliddomain-.com", None, False),
])
def test_parse_list_line(line, expected_domain, expected_whitelist):
    domain, is_whitelist = parse_list_line(line)
    assert domain == expected_domain
    assert is_whitelist == expected_whitelist
