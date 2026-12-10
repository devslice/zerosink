import asyncio
import time
from unittest.mock import patch

import dnslib
import pytest
from fastapi import HTTPException

from backend import auth, dns_engine, lists


def test_parse_list_entry_formats_and_safety():
    # Standard AdGuard block & exception
    assert lists.parse_list_entry("||ads.example.com^") == ("ads.example.com", "block")
    assert lists.parse_list_entry("@@||safe.example.com^") == ("safe.example.com", "allow")
    assert lists.parse_list_entry("||ads.example.com^$important") == ("ads.example.com", "block")
    assert lists.parse_list_entry("||broken.example.com^$badfilter") == ("broken.example.com", "badfilter")

    # Path, cosmetic, regex, and conditional browser modifiers must be skipped (never over-block root domain)
    assert lists.parse_list_entry("||example.com/ads/banner.js")[1] == "skip"
    assert lists.parse_list_entry("example.com##.ad-banner")[1] == "skip"
    assert lists.parse_list_entry("/^ads\\d+\\.example\\.com$/")[1] == "skip"
    assert lists.parse_list_entry("||cdn.example.com^$third-party")[1] == "skip"

    # Hosts & wildcard & reserved domains
    assert lists.parse_list_entry("0.0.0.0 tracker.test.com # inline comment") == ("tracker.test.com", "block")
    assert lists.parse_list_entry("127.0.0.1 localhost")[1] == "skip"
    assert lists.parse_list_entry("0.0.0.0 zerosink.local")[1] == "skip"
    assert lists.parse_list_entry("*.telemetry.example.org") == ("telemetry.example.org", "block")

    # Backwards-compatible wrapper
    assert lists.parse_list_line("||bad.example.com^$badfilter") == (None, False)
    assert lists.parse_list_line("@@||allow.example.com^") == ("allow.example.com", True)


def test_validate_adlist_url_blocks_ssrf():
    assert lists.validate_adlist_url("https://small.oisd.nl") == "https://small.oisd.nl"

    for bad_url in [
        "file:///etc/passwd",
        "ftp://example.com/hosts.txt",
        "http://localhost/hosts.txt",
        "http://zerosink.local/hosts.txt",
        "http://127.0.0.1/hosts.txt",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1/hosts.txt",
        "http://10.0.0.5/hosts.txt",
    ]:
        with pytest.raises(ValueError):
            lists.validate_adlist_url(bad_url)


def test_auth_rate_limit_and_temp_token_lifecycle():
    key = "10.0.0.99:login"
    auth.clear_auth_failures(key)

    for _ in range(auth.AUTH_MAX_FAILURES):
        auth.record_auth_failure(key)

    with pytest.raises(HTTPException) as exc:
        auth.check_auth_rate_limit(key)
    assert exc.value.status_code == 429

    auth.clear_auth_failures(key)
    auth.check_auth_rate_limit(key)

    # Temp token replay & attempt limit
    tok = auth.create_temp_token({"sub": "admin"})
    payload = auth.verify_token(tok)
    assert auth.verify_temp_token_usable(payload) is True

    for _ in range(auth.TEMP_TOKEN_MAX_ATTEMPTS):
        auth.record_temp_token_failure(payload)
    assert auth.verify_temp_token_usable(payload) is False

    tok2 = auth.create_temp_token({"sub": "admin"})
    payload2 = auth.verify_token(tok2)
    auth.consume_temp_token(payload2)
    assert auth.verify_temp_token_usable(payload2) is False


def test_dns_engine_shields_and_cname_cloaking():
    dns_engine.DNS_CACHE.clear()
    dns_engine.CUSTOM_RULES_CACHE = {
        1: {"allow": set(), "deny": {"cloaked-tracker.com", "custom-blocked.com"}, "allow_regex": [], "deny_regex": []}
    }
    dns_engine.ADLIST_EXCEPTIONS_CACHE = {}
    dns_engine.LOCAL_DNS_CACHE = {}
    dns_engine.CLIENTS_CACHE = []
    dns_engine.BLOCKING_DISABLED_UNTIL = 0.0
    dns_engine.BLOCK_DOH_CANARY = True
    dns_engine.SAFESEARCH_ENABLED = True
    dns_engine.CNAME_CLOAKING_ENABLED = True
    dns_engine.BLOCK_REDIRECT_IP = "192.168.1.50"

    async def _run():
        # 1. DoH canary -> NXDOMAIN
        q_canary = dnslib.DNSRecord.question("use-application-dns.net", "A").pack()
        resp_canary = dnslib.DNSRecord.parse(await dns_engine.resolve_dns(q_canary, "192.168.1.10", "UDP"))
        assert resp_canary.header.rcode == dnslib.RCODE.NXDOMAIN

        # 2. SafeSearch VIP
        q_ss = dnslib.DNSRecord.question("www.google.com", "A").pack()
        resp_ss = dnslib.DNSRecord.parse(await dns_engine.resolve_dns(q_ss, "192.168.1.10", "UDP"))
        assert str(resp_ss.rr[0].rdata) == "216.239.38.120"

        # 3. Custom blacklist -> blockpage redirect IP
        q_custom = dnslib.DNSRecord.question("custom-blocked.com", "A").pack()
        resp_custom = dnslib.DNSRecord.parse(await dns_engine.resolve_dns(q_custom, "192.168.1.10", "UDP"))
        assert str(resp_custom.rr[0].rdata) == "192.168.1.50"

        # 4. Adlist block -> fast 0.0.0.0 sinkhole (not redirect IP)
        with patch("backend.dns_engine.is_domain_in_blocklist", return_value=True):
            q_ad = dnslib.DNSRecord.question("doubleclick.net", "A").pack()
            resp_ad = dnslib.DNSRecord.parse(await dns_engine.resolve_dns(q_ad, "192.168.1.10", "UDP"))
            assert str(resp_ad.rr[0].rdata) == "0.0.0.0"

        # 5. CNAME cloaking unmasking
        upstream_reply = dnslib.DNSRecord.question("metrics.firstparty.com", "A").reply()
        upstream_reply.add_answer(
            dnslib.RR("metrics.firstparty.com", dnslib.QTYPE.CNAME, ttl=120, rdata=dnslib.CNAME("sub.cloaked-tracker.com"))
        )
        upstream_reply.add_answer(
            dnslib.RR("sub.cloaked-tracker.com", dnslib.QTYPE.A, ttl=120, rdata=dnslib.A("1.2.3.4"))
        )
        with patch("backend.dns_engine.is_domain_in_blocklist", return_value=False), \
             patch("backend.dns_engine.forward_dns_doh", return_value=upstream_reply.pack()):
            q_cname = dnslib.DNSRecord.question("metrics.firstparty.com", "A").pack()
            resp_cname = dnslib.DNSRecord.parse(await dns_engine.resolve_dns(q_cname, "192.168.1.10", "UDP"))
            assert str(resp_cname.rr[0].rdata) == "0.0.0.0"

    asyncio.run(_run())


def test_dns_cache_bounded_eviction():
    dns_engine.DNS_CACHE.clear()
    now = time.time()
    original_max = dns_engine.MAX_DNS_CACHE_SIZE
    try:
        dns_engine.MAX_DNS_CACHE_SIZE = 20
        for i in range(25):
            dns_engine._cache_dns_response((1, f"d{i}.example.com", 1), (b"x", now + 60, False), now)
        assert len(dns_engine.DNS_CACHE) <= 20
    finally:
        dns_engine.MAX_DNS_CACHE_SIZE = original_max
        dns_engine.DNS_CACHE.clear()


def test_user_account_profile_and_multi_user_api(tmp_path):
    from fastapi.testclient import TestClient
    from backend import config, database, main

    temp_db = str(tmp_path / "test_users.db")
    with patch.object(config, "DB_PATH", temp_db), patch.object(database, "DB_PATH", temp_db), patch.object(main, "DB_PATH", temp_db):
        database.init_db()
        token = auth.create_access_token({"sub": config.DEFAULT_ADMIN_USER})
        client = TestClient(main.app)
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Check auth status returns email and username
        r_status = client.get("/api/auth/status", headers=headers)
        assert r_status.status_code == 200
        assert r_status.json()["username"] == config.DEFAULT_ADMIN_USER
        assert r_status.json()["email"] == ""

        # 2. Reject profile update with wrong password
        r_bad_pw = client.post(
            "/api/auth/profile",
            json={"username": "newadmin", "email": "admin@zerosink.local", "current_password": "wrongpassword"},
            headers=headers,
        )
        assert r_bad_pw.status_code == 400

        # 3. Reject invalid email
        r_bad_email = client.post(
            "/api/auth/profile",
            json={"username": "newadmin", "email": "not-an-email", "current_password": config.DEFAULT_ADMIN_PASSWORD},
            headers=headers,
        )
        assert r_bad_email.status_code == 400

        # 4. Valid profile update updates username & email and returns fresh token
        r_ok = client.post(
            "/api/auth/profile",
            json={"username": "newadmin", "email": "admin@example.com", "current_password": config.DEFAULT_ADMIN_PASSWORD},
            headers=headers,
        )
        assert r_ok.status_code == 200
        data = r_ok.json()
        assert data["username"] == "newadmin"
        assert data["email"] == "admin@example.com"
        new_headers = {"Authorization": f"Bearer {data['access_token']}"}

        # 5. Create second admin user & list users
        r_create = client.post(
            "/api/users",
            json={"username": "co_admin", "email": "co@example.com", "password": "StrongPassword123"},
            headers=new_headers,
        )
        assert r_create.status_code == 200
        new_uid = r_create.json()["id"]

        r_list = client.get("/api/users", headers=new_headers)
        assert r_list.status_code == 200
        usernames = [u["username"] for u in r_list.json()]
        assert "newadmin" in usernames and "co_admin" in usernames

        # 6. Cannot delete own active account, can delete second user
        my_id = [u["id"] for u in r_list.json() if u["username"] == "newadmin"][0]
        assert client.delete(f"/api/users/{my_id}", headers=new_headers).status_code == 400
        assert client.delete(f"/api/users/{new_uid}", headers=new_headers).status_code == 200
