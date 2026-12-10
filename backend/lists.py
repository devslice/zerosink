import gzip
import ipaddress
import logging
import re
import socket
import sqlite3
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Generator, Optional, Tuple

from backend.database import get_db_connection

logger = logging.getLogger("zerosink.lists")

# Regex to validate multi-label DNS domain names (requires at least one dot and alphabetic TLD)
DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)"
    r"([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$"
)

# Cosmetic / scriptlet markers in Adblock Plus & AdGuard filter lists (never DNS rules)
COSMETIC_MARKERS = ("##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#%#", "#@%#", "$$")

# AdGuard modifiers allowed for whole-domain DNS blocking
ALLOWED_DNS_MODIFIERS = {"important", "all", "doc", "document"}

# Reserved/local domains that must never be sinkholed by public lists
RESERVED_DOMAINS = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "zerosink.local",
    "wpad.local",
}

# Verified, live (200 OK), Pi-Zero-friendly curated blocklist catalogue
CURATED_BLOCKLIST_CATALOG = [
    {
        "key": "stevenblack_base",
        "name": "StevenBlack Base Unified",
        "desc": "Consolidated hosts file blocking major adware and malware networks.",
        "category": "Ads",
        "recommended": True,
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    },
    {
        "key": "adguard_dns",
        "name": "AdGuard DNS Filter",
        "desc": "Comprehensive AdGuard network filter optimized specifically for DNS blockers.",
        "category": "Ads",
        "recommended": True,
        "url": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    },
    {
        "key": "hagezi_light",
        "name": "HaGeZi Multi Light",
        "desc": "Balanced, low-false-positive protection against ads, trackers, telemetry, and scam domains.",
        "category": "Ads",
        "recommended": True,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt",
    },
    {
        "key": "hagezi_normal",
        "name": "HaGeZi Multi Normal",
        "desc": "All-around broom cleaning the internet of ads, affiliate trackers, phishing, and malware.",
        "category": "Ads",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt",
    },
    {
        "key": "hagezi_pro",
        "name": "HaGeZi Multi Pro",
        "desc": "Extended aggressive protection against ads, tracking, telemetry, and malvertising.",
        "category": "Ads",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
    },
    {
        "key": "hagezi_pro_plus",
        "name": "HaGeZi Multi PRO++",
        "desc": "Aggressive sweeper blocking stubborn mobile/news app ads, video ad networks, trackers, and telemetry.",
        "category": "Ads",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt",
    },
    {
        "key": "onehosts_lite",
        "name": "1Hosts (Lite)",
        "desc": "Balanced, mobile-app-friendly blocklist targeting in-app ads, analytics, and news trackers.",
        "category": "Ads",
        "recommended": False,
        "url": "https://badmojr.github.io/1Hosts/Lite/adblock.txt",
    },
    {
        "key": "goodbyeads",
        "name": "GoodbyeAds (Mobile & In-App)",
        "desc": "Targets stubborn iOS/Android in-app ads, video ad networks, and mobile tracking SDKs.",
        "category": "Ads",
        "recommended": False,
        "url": "https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Hosts/GoodbyeAds.txt",
    },
    {
        "key": "easylist_dns",
        "name": "EasyList (Firebog DNS)",
        "desc": "Core EasyList ad-server domains extracted for DNS-level ad blocking.",
        "category": "Ads",
        "recommended": False,
        "url": "https://v.firebog.net/hosts/Easylist.txt",
    },
    {
        "key": "oisd_small",
        "name": "OISD Basic (Small)",
        "desc": "Famous 'set-and-forget' adblock list engineered for near-zero false positives.",
        "category": "Ads",
        "recommended": False,
        "url": "https://small.oisd.nl",
    },
    {
        "key": "oisd_big",
        "name": "OISD Big",
        "desc": "Full OISD blocklist covering ads, mobile trackers, telemetry, and malvertising.",
        "category": "Ads",
        "recommended": False,
        "url": "https://big.oisd.nl",
    },
    {
        "key": "hagezi_popup",
        "name": "HaGeZi Anti-Pop-Up Ads",
        "desc": "Targets intrusive pop-up, pop-under, and redirect ad networks.",
        "category": "Ads",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/popupads.txt",
    },
    {
        "key": "peter_lowe",
        "name": "Peter Lowe's Ad & Tracking",
        "desc": "Veteran, ultra-clean list of dedicated ad and tracking servers.",
        "category": "Ads",
        "recommended": False,
        "url": "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
    },
    {
        "key": "tracking",
        "name": "EasyPrivacy Tracking Filter",
        "desc": "Blocks web bugs, fingerprinting scripts, analytics, and behavioral trackers.",
        "category": "Privacy",
        "recommended": True,
        "url": "https://v.firebog.net/hosts/Easyprivacy.txt",
    },
    {
        "key": "hagezi_tif_mini",
        "name": "HaGeZi Threat Intelligence (Mini)",
        "desc": "Curated threat-intel feed blocking active malware, C2, ransomware, and phishing domains.",
        "category": "Security",
        "recommended": True,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.mini.txt",
    },
    {
        "key": "malware",
        "name": "URLhaus Malicious Domains",
        "desc": "Active malware distribution sites tracked by abuse.ch URLhaus (Malware-Filter mirror).",
        "category": "Security",
        "recommended": True,
        "url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
    },
    {
        "key": "phishing_army",
        "name": "Phishing Army",
        "desc": "Blocks credential phishing, banking scams, and fraudulent login domains.",
        "category": "Security",
        "recommended": False,
        "url": "https://phishing.army/download/phishing_army_blocklist.txt",
    },
    {
        "key": "hagezi_fake",
        "name": "HaGeZi Fake Shops & Scams",
        "desc": "Protects against fake online stores, scam giveaways, and fraudulent domains.",
        "category": "Security",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/fake.txt",
    },
    {
        "key": "dandelion_malware",
        "name": "Dandelion Sprout Anti-Malware",
        "desc": "Hand-curated anti-malware, scam, and malicious redirect hostfile.",
        "category": "Security",
        "recommended": False,
        "url": "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt",
    },
    {
        "key": "nocoin",
        "name": "NoCoin Cryptomining",
        "desc": "Blocks browser-based cryptocurrency miners and cryptojacking scripts.",
        "category": "Security",
        "recommended": False,
        "url": "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
    },
    {
        "key": "smarttv_perflyst",
        "name": "Perflyst Smart-TV Telemetry",
        "desc": "Blocks ACR spying, menu ads, and telemetry on Samsung, LG, Sony, Roku, and Panasonic TVs.",
        "category": "Telemetry",
        "recommended": False,
        "url": "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt",
    },
    {
        "key": "hagezi_winoffice",
        "name": "HaGeZi Windows & Office Telemetry",
        "desc": "Blocks native Microsoft Windows and Office diagnostic/telemetry endpoints.",
        "category": "Telemetry",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.winoffice.txt",
    },
    {
        "key": "hagezi_apple",
        "name": "HaGeZi Apple Native Telemetry",
        "desc": "Blocks native iOS, macOS, and tvOS metrics and ad-attribution endpoints.",
        "category": "Telemetry",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.apple.txt",
    },
    {
        "key": "hagezi_amazon",
        "name": "HaGeZi Amazon & FireTV Telemetry",
        "desc": "Blocks Echo, Alexa, Kindle, and FireTV native tracking and ad telemetry.",
        "category": "Telemetry",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.amazon.txt",
    },
    {
        "key": "hagezi_samsung",
        "name": "HaGeZi Samsung Native Telemetry",
        "desc": "Blocks native Samsung phone, tablet, and Smart TV ads, ACR, and telemetry.",
        "category": "Telemetry",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.samsung.txt",
    },
    {
        "key": "hagezi_lg",
        "name": "HaGeZi LG webOS Telemetry",
        "desc": "Blocks native LG Smart TV tracking, ads, and telemetry.",
        "category": "Telemetry",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.lgwebos.txt",
    },
    {
        "key": "hagezi_roku",
        "name": "HaGeZi Roku Native Telemetry",
        "desc": "Blocks Roku streaming device ads, metrics, and telemetry.",
        "category": "Telemetry",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.roku.txt",
    },
    {
        "key": "hagezi_doh_bypass",
        "name": "HaGeZi Encrypted DNS / VPN Bypass",
        "desc": "Blocks public DoH, DoT, and web-proxy endpoints so client devices cannot bypass ZeroSink.",
        "category": "Bypass",
        "recommended": False,
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh-vpn-proxy-bypass.txt",
    },
    {
        "key": "oisd_nsfw_small",
        "name": "OISD NSFW / Adult Filter",
        "desc": "Blocks explicit adult domains with minimal false positives on mainstream sites.",
        "category": "Family",
        "recommended": False,
        "url": "https://nsfw-small.oisd.nl",
    },
    {
        "key": "stevenblack_porn",
        "name": "StevenBlack Porn Filter",
        "desc": "Comprehensive hosts list blocking adult and pornographic websites for child safety.",
        "category": "Family",
        "recommended": False,
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts",
    },
]


def validate_adlist_url(url: str, resolve_dns: bool = False) -> str:
    """
    Validate a blocklist URL to prevent SSRF, local file reads (file://),
    and internal metadata/loopback probing.
    Returns the cleaned URL string or raises ValueError.
    """
    if not url or not isinstance(url, str):
        raise ValueError("Blocklist URL is required.")

    clean_url = url.strip()
    if len(clean_url) > 2048:
        raise ValueError("Blocklist URL is too long.")

    parsed = urllib.parse.urlparse(clean_url)
    if parsed.scheme.lower() not in ("https", "http"):
        raise ValueError("Blocklist URL must use https:// or http://.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Blocklist URL is missing a valid hostname.")

    if hostname in ("localhost", "localhost.localdomain", "zerosink.local") or hostname.endswith(".local"):
        raise ValueError("Blocklist URL cannot target localhost or .local hostnames.")

    def _check_ip_forbidden(ip_obj: ipaddress._BaseAddress):
        if (
            ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_unspecified
            or ip_obj.is_multicast
            or ip_obj.is_private
            or ip_obj.is_reserved
        ):
            raise ValueError(f"Blocklist URL cannot target private or internal IP address ({ip_obj}).")

    # Check literal IP hostnames
    try:
        ip_obj = ipaddress.ip_address(hostname)
        _check_ip_forbidden(ip_obj)
    except ValueError as ve:
        if "cannot target" in str(ve):
            raise
        # Hostname is a domain name; optionally verify resolved IPs at fetch time
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
                for info in infos:
                    resolved_ip = ipaddress.ip_address(info[4][0])
                    _check_ip_forbidden(resolved_ip)
            except ValueError:
                raise
            except Exception as e:
                raise ValueError(f"Could not resolve blocklist host '{hostname}': {e}")

    return clean_url


def _normalize_candidate_domain(raw: str) -> Optional[str]:
    """Normalize and validate a candidate domain extracted from a rule."""
    d = raw.strip().lower().strip(".")
    if d.startswith("*."):
        d = d[2:]
    if not d or d in RESERVED_DOMAINS:
        return None
    if not DOMAIN_REGEX.match(d):
        return None
    return d


def parse_list_entry(line: str) -> Tuple[Optional[str], str]:
    """
    Parse a single line from a hosts, domain, OISD, HaGeZi, or AdGuard DNS filter list.

    Returns (domain, rule_kind) where rule_kind is one of:
      - 'block'     : block domain and its subdomains
      - 'allow'     : upstream @@|| exception rule
      - 'badfilter' : AdGuard $badfilter cancellation rule
      - 'skip'      : comment, cosmetic rule, path rule, or unsupported modifier
    """
    line = line.strip()
    if not line or line[0] in ("!", "#", "[", ";"):
        return None, "skip"

    # Skip regex rules (/.../) and cosmetic/scriptlet rules (##, #@#, #$#, #%#, etc.)
    if line.startswith("/") and (line.endswith("/") or "/$" in line):
        return None, "skip"
    if any(marker in line for marker in COSMETIC_MARKERS):
        return None, "skip"

    # Strip trailing comments preceded by whitespace (e.g. "0.0.0.0 ads.example.com # tracker")
    # or comments in simple hosts/domain files
    if "#" in line:
        line = line.split("#", 1)[0].strip()
    if ";" in line and not line.startswith(("||", "@@")):
        line = line.split(";", 1)[0].strip()
    if not line:
        return None, "skip"

    # Inspect AdGuard / ABP '$' modifiers before extracting domain
    is_badfilter = False
    if "$" in line:
        rule_part, mod_part = line.split("$", 1)
        mods = {m.strip().lower() for m in mod_part.split(",") if m.strip()}
        if "badfilter" in mods:
            is_badfilter = True
        else:
            # Skip conditional browser/client modifiers (e.g. $third-party, $popup, $script, $dnstype, $dnsrewrite)
            # so path/context-specific rules never over-block an entire root domain at the DNS layer.
            unsupported = mods - ALLOWED_DNS_MODIFIERS
            if unsupported:
                return None, "skip"
        line = rule_part.strip()
        if not line:
            return None, "skip"

    # 1. AdGuard Exception / Whitelist Rule: @@||domain^
    if line.startswith("@@||") or line.startswith("@@|http"):
        if not line.startswith("@@||"):
            return None, "skip"
        body = line[4:].rstrip("|")
        if "^" in body:
            host_part, rest = body.split("^", 1)
            if rest.strip():
                return None, "skip"
        else:
            host_part = body
        # Reject URL-path rules (e.g. @@||example.com/ads.js)
        if "/" in host_part or ":" in host_part:
            return None, "skip"
        domain = _normalize_candidate_domain(host_part)
        if domain:
            return domain, ("badfilter" if is_badfilter else "allow")
        return None, "skip"

    # 2. AdGuard Block Rule: ||domain^
    if line.startswith("||"):
        body = line[2:].rstrip("|")
        if "^" in body:
            host_part, rest = body.split("^", 1)
            if rest.strip():
                return None, "skip"
        else:
            host_part = body
        # Reject URL-path or port rules (e.g. ||example.com/ads/banner.js)
        if "/" in host_part or ":" in host_part:
            return None, "skip"
        domain = _normalize_candidate_domain(host_part)
        if domain:
            return domain, ("badfilter" if is_badfilter else "block")
        return None, "skip"

    # Skip any other ABP rules starting with @@, |http, etc.
    if line.startswith(("@@", "|")):
        return None, "skip"

    # 3. Hosts format: 0.0.0.0 domain / 127.0.0.1 domain / ::1 domain / :: domain
    tokens = line.split()
    if len(tokens) >= 2:
        first = tokens[0]
        if first in ("0.0.0.0", "127.0.0.1", "::1", "::"):
            domain = _normalize_candidate_domain(tokens[1])
            if domain:
                return domain, ("badfilter" if is_badfilter else "block")
        return None, "skip"

    # 4. Plain domain or wildcard domain list (e.g. ads.example.com or *.ads.example.com)
    clean_single = line.rstrip("^|")
    if "/" in clean_single or ":" in clean_single:
        return None, "skip"
    domain = _normalize_candidate_domain(clean_single)
    if domain:
        return domain, ("badfilter" if is_badfilter else "block")

    return None, "skip"


def parse_list_line(line: str) -> Tuple[Optional[str], bool]:
    """
    Backwards-compatible wrapper around parse_list_entry.
    Returns (domain, is_whitelist) or (None, False).
    Note: $badfilter lines return (None, False) here so legacy callers never treat them as blocks.
    """
    domain, kind = parse_list_entry(line)
    if kind == "block":
        return domain, False
    if kind == "allow":
        return domain, True
    return None, False


def stream_list_entries(url: str) -> Generator[Tuple[str, str], None, None]:
    """Stream parsed (domain, rule_kind) entries line-by-line from a validated URL with gzip support."""
    clean_url = validate_adlist_url(url, resolve_dns=True)
    logger.info(f"Streaming list from {clean_url}")

    req = urllib.request.Request(
        clean_url,
        headers={
            "User-Agent": "ZeroSink/1.3 (Raspberry Pi Zero 2 W; DNS AdBlocker)",
            "Accept-Encoding": "gzip",
        },
    )
    context = ssl.create_default_context()

    with urllib.request.urlopen(req, context=context, timeout=25) as response:
        encoding = (response.headers.get("Content-Encoding") or "").lower()
        stream = gzip.GzipFile(fileobj=response) if "gzip" in encoding else response
        for line_bytes in stream:
            line = line_bytes.decode("utf-8", errors="ignore")
            domain, kind = parse_list_entry(line)
            if domain and kind in ("block", "allow", "badfilter"):
                yield domain, kind


def stream_list_domains(url: str) -> Generator[Tuple[str, bool], None, None]:
    """Backwards-compatible generator yielding (domain, is_whitelist)."""
    for domain, kind in stream_list_entries(url):
        if kind == "block":
            yield domain, False
        elif kind == "allow":
            yield domain, True


def compile_group_lists(group_id: int):
    """
    Download and compile all enabled lists for a specific group.
    Applies AdGuard $badfilter cancellations and @@|| exception rules, tracks per-list
    domain counts and errors, and uses atomic table swapping to prevent read-locks.
    """
    try:
        group_id = int(group_id)
    except (ValueError, TypeError):
        logger.error(f"Invalid group_id type provided to compile_group_lists: {group_id}")
        return

    conn = get_db_connection()
    cursor = conn.cursor()

    temp_table_name = f"compiled_blocks_temp_{group_id}"
    temp_exc_table = f"compiled_exceptions_temp_{group_id}"

    try:
        cursor.execute("SELECT id, name, url FROM adlists WHERE group_id = ? AND enabled = 1", (group_id,))
        lists = cursor.fetchall()

        if not lists:
            logger.info(f"No enabled adlists found for group {group_id}. Clearing compiled blocks.")
            cursor.execute("DELETE FROM compiled_blocks WHERE group_id = ?", (group_id,))
            cursor.execute("DELETE FROM compiled_exceptions WHERE group_id = ?", (group_id,))
            conn.commit()
            _notify_dns_engine_after_compile()
            return

        logger.info(f"Compiling blocks for group {group_id}. Found {len(lists)} active lists.")

        cursor.execute(f"DROP TABLE IF EXISTS {temp_table_name}")
        cursor.execute(f"CREATE TABLE {temp_table_name} (domain TEXT PRIMARY KEY)")

        cursor.execute(f"DROP TABLE IF EXISTS {temp_exc_table}")
        cursor.execute(f"CREATE TABLE {temp_exc_table} (domain TEXT PRIMARY KEY)")

        batch = []
        batch_size = 2500
        badfilters = set()
        exceptions = set()
        now_iso = datetime.now(timezone.utc).isoformat()

        for lst in lists:
            list_id, name, url = lst["id"], lst["name"], lst["url"]
            list_block_count = 0
            try:
                for domain, kind in stream_list_entries(url):
                    if kind == "block":
                        batch.append((domain,))
                        list_block_count += 1
                        if len(batch) >= batch_size:
                            cursor.executemany(f"INSERT OR IGNORE INTO {temp_table_name} (domain) VALUES (?)", batch)
                            batch = []
                    elif kind == "allow":
                        exceptions.add(domain)
                    elif kind == "badfilter":
                        badfilters.add(domain)

                if batch:
                    cursor.executemany(f"INSERT OR IGNORE INTO {temp_table_name} (domain) VALUES (?)", batch)
                    batch = []

                cursor.execute(
                    "UPDATE adlists SET domain_count = ?, last_updated = ?, last_error = NULL WHERE id = ?",
                    (list_block_count, now_iso, list_id),
                )
                conn.commit()
                logger.info(f"Loaded adlist '{name}' ({list_block_count} rules).")
            except Exception as e:
                batch = []
                err_msg = str(e)[:240]
                logger.error(f"Failed to load adlist '{name}' from {url}: {err_msg}")
                cursor.execute(
                    "UPDATE adlists SET last_updated = ?, last_error = ? WHERE id = ?",
                    (now_iso, err_msg, list_id),
                )
                conn.commit()
                continue

        # Remove $badfilter and exact @@|| exception domains from compiled blocks
        domains_to_unblock = badfilters | exceptions
        if domains_to_unblock:
            unblock_list = [(d,) for d in domains_to_unblock]
            for i in range(0, len(unblock_list), 1000):
                cursor.executemany(
                    f"DELETE FROM {temp_table_name} WHERE domain = ?",
                    unblock_list[i : i + 1000],
                )

        # Store @@|| exceptions (excluding any cancelled by $badfilter) so subdomain exceptions
        # override blocked parent domains in adlists while still yielding to local custom_rules
        active_exceptions = [(d,) for d in (exceptions - badfilters)]
        if active_exceptions:
            cursor.executemany(
                f"INSERT OR IGNORE INTO {temp_exc_table} (domain) VALUES (?)",
                active_exceptions,
            )

        cursor.execute(f"SELECT COUNT(*) as cnt FROM {temp_table_name}")
        unique_count = cursor.fetchone()["cnt"]
        logger.info(
            f"Group {group_id}: Compiled {unique_count} unique blocked domains "
            f"({len(active_exceptions)} upstream exceptions, {len(badfilters)} badfilters)."
        )
        conn.commit()

        # Atomic swap for compiled_blocks and compiled_exceptions
        cursor.execute("DELETE FROM compiled_blocks WHERE group_id = ?", (group_id,))
        cursor.execute(
            f"INSERT INTO compiled_blocks (group_id, domain) SELECT ?, domain FROM {temp_table_name}",
            (group_id,),
        )
        cursor.execute("DELETE FROM compiled_exceptions WHERE group_id = ?", (group_id,))
        cursor.execute(
            f"INSERT INTO compiled_exceptions (group_id, domain) SELECT ?, domain FROM {temp_exc_table}",
            (group_id,),
        )

        cursor.execute(f"DROP TABLE IF EXISTS {temp_table_name}")
        cursor.execute(f"DROP TABLE IF EXISTS {temp_exc_table}")
        conn.commit()
        logger.info(f"Group {group_id}: Atomic swap complete.")

        _notify_dns_engine_after_compile()

    except Exception as e:
        logger.error(f"Failed compiling group {group_id} lists: {e}")
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        try:
            conn.execute(f"DROP TABLE IF EXISTS {temp_table_name}")
            conn.execute(f"DROP TABLE IF EXISTS {temp_exc_table}")
        except sqlite3.Error:
            pass
    finally:
        conn.close()


def _notify_dns_engine_after_compile():
    """Refresh DNS engine exception cache and flush DNS cache after list compilation."""
    try:
        from backend.dns_engine import flush_dns_cache, reload_adlist_exceptions_cache

        reload_adlist_exceptions_cache()
        flush_dns_cache()
    except Exception as e:
        logger.debug(f"Could not notify dns_engine after compile: {e}")


def compile_all_groups():
    """Compile adlists for all groups in the database."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name FROM groups")
    groups = cursor.fetchall()
    conn.close()

    for g in groups:
        compile_group_lists(g["id"])
