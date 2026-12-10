import asyncio
import socket
import time
import ipaddress
import logging
import re
import json
from datetime import datetime, timezone
import dnslib
import httpx
from backend.config import DNS_HOST, DNS_PORT, UPSTREAM_DNS, UPSTREAM_DNS_PROVIDER
from backend.database import get_db_connection

logger = logging.getLogger("zerosink.dns")

# ---------------------------------------------------------------------------
# Local IP Detection — used for web-block redirect responses
# ---------------------------------------------------------------------------
def _detect_local_ip() -> str:
    """Detect the Pi's own LAN IP for use as the block redirect destination."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.254.254.254", 1))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()

# Module-level redirect IP — updated at server start
BLOCK_REDIRECT_IP: str = _detect_local_ip()

# App categories domain mappings
# Entries prefixed with "*." are wildcard patterns matching any subdomain.
APP_CATEGORIES = {
    "social": {
        "tiktok": [
            "tiktok.com", "*.tiktok.com", "tiktokv.com", "*.tiktokv.com",
            "tiktokcdn.com", "*.tiktokcdn.com", "tiktokcdn-us.com", "*.tiktokcdn-us.com",
            "ibyteimg.com", "*.ibyteimg.com", "byteimg.com", "*.byteimg.com",
            "byteoversea.com", "*.byteoversea.com", "muscdn.com", "*.muscdn.com",
            "musical.ly", "*.musical.ly",
        ],
        "instagram": ["instagram.com", "*.instagram.com", "cdninstagram.com", "*.cdninstagram.com"],
        "snapchat": [
            "snapchat.com", "*.snapchat.com", "sc-cdn.net", "*.sc-cdn.net",
            "snapkit.com", "*.snapkit.com", "snap-dev.net", "*.snap-dev.net",
        ],
        "facebook": [
            "facebook.com", "*.facebook.com", "fbcdn.net", "*.fbcdn.net",
            "facebook.net", "*.facebook.net", "fb.com", "*.fb.com", "messenger.com", "*.messenger.com",
        ],
        "reddit": [
            "reddit.com", "*.reddit.com", "redd.it", "*.redd.it",
            "redditmedia.com", "*.redditmedia.com", "redditstatic.com", "*.redditstatic.com",
        ],
        "twitter": [
            "twitter.com", "*.twitter.com", "x.com", "*.x.com",
            "twimg.com", "*.twimg.com", "t.co",
        ],
        # WhatsApp — standalone social app with deep CDN bypass vectors
        "whatsapp": [
            "whatsapp.com", "*.whatsapp.com", "whatsapp.net", "*.whatsapp.net",
            "wa.me", "*.wa.me", "fbcdn.net", "*.fbcdn.net",
        ],
    },
    "gaming": {
        "roblox": ["roblox.com", "*.roblox.com", "rbxcdn.com", "*.rbxcdn.com"],
        "fortnite": [
            "fortnite.com", "*.fortnite.com", "epicgames.com", "*.epicgames.com",
            "epicgames.dev", "*.epicgames.dev", "unrealengine.com", "*.unrealengine.com",
        ],
        "steam": [
            "steampowered.com", "*.steampowered.com",
            "steamcommunity.com", "*.steamcommunity.com",
            "steamstatic.com", "*.steamstatic.com", "steamcontent.com", "*.steamcontent.com",
        ],
        "minecraft": ["minecraft.net", "*.minecraft.net", "mojang.com", "*.mojang.com", "minecraftservices.com", "*.minecraftservices.com"],
        "discord": [
            "discord.com", "*.discord.com", "discord.gg", "*.discord.gg",
            "discord.media", "*.discord.media",
            "discordapp.com", "*.discordapp.com",
            "discordapp.net", "*.discordapp.net",
        ],
        "playstation": [
            "playstation.com", "*.playstation.com",
            "playstation.net", "*.playstation.net",
            "sonyentertainmentnetwork.com", "*.sonyentertainmentnetwork.com",
        ],
        "xbox": [
            "xbox.com", "*.xbox.com", "xboxlive.com", "*.xboxlive.com",
            "xboxservices.com", "*.xboxservices.com", "gamepass.com", "*.gamepass.com",
        ],
    },
    "entertainment": {
        "youtube": [
            "youtube.com", "*.youtube.com", "ytimg.com", "*.ytimg.com",
            "ggpht.com", "*.ggpht.com", "googlevideo.com", "*.googlevideo.com",
            "youtu.be", "*.youtu.be", "youtube-nocookie.com", "*.youtube-nocookie.com",
        ],
        "netflix": [
            "netflix.com", "*.netflix.com",
            "nflxvideo.net", "*.nflxvideo.net",
            "nflxext.com", "*.nflxext.com",
            "nflximg.net", "*.nflximg.net",
            "nflxso.net", "*.nflxso.net",
        ],
        "twitch": ["twitch.tv", "*.twitch.tv", "ttvnw.net", "*.ttvnw.net", "jtvnw.net", "*.jtvnw.net"],
        "disney": [
            "disneyplus.com", "*.disneyplus.com",
            "disney.com", "*.disney.com",
            "disney-plus.net", "*.disney-plus.net",
            "dssott.com", "*.dssott.com",
            "bamgrid.com", "*.bamgrid.com",
        ],
        "prime": [
            "primevideo.com", "*.primevideo.com",
            "amazonvideo.com", "*.amazonvideo.com",
            "aiv-cdn.net", "*.aiv-cdn.net",
        ],
    },
    "adult": {
        "all": [
            "pornhub.com", "*.pornhub.com", "phncdn.com", "*.phncdn.com",
            "xvideos.com", "*.xvideos.com", "xnxx.com", "*.xnxx.com",
            "xhamster.com", "*.xhamster.com", "redtube.com", "*.redtube.com",
            "youporn.com", "*.youporn.com", "spankbang.com", "*.spankbang.com",
            "onlyfans.com", "*.onlyfans.com", "chaturbate.com", "*.chaturbate.com",
        ]
    },
}

COMPILED_EXACT = {}
COMPILED_SUFFIX = {}

def _compile_patterns():
    for cat, apps in APP_CATEGORIES.items():
        COMPILED_EXACT[cat] = {}
        COMPILED_SUFFIX[cat] = {}

        all_exact = set()
        all_suffix = []

        for app, patterns in apps.items():
            exact = set()
            suffix = []
            for p in patterns:
                if p.startswith("*."):
                    base = p[2:]
                    exact.add(base)
                    suffix.append("." + base)
                else:
                    exact.add(p)
            COMPILED_EXACT[cat][app] = exact
            COMPILED_SUFFIX[cat][app] = tuple(suffix)

            all_exact.update(exact)
            all_suffix.extend(suffix)

        COMPILED_EXACT[cat]["all"] = all_exact
        COMPILED_SUFFIX[cat]["all"] = tuple(all_suffix)

_compile_patterns()

# ---------------------------------------------------------------------------
# Engine-level native deny list — blocked regardless of group custom rules.
# Used to catch deep WhatsApp / Meta CDN bypass paths at the engine level.
# These are matched as wildcard suffix patterns (same logic as APP_CATEGORIES).
# ---------------------------------------------------------------------------
ENGINE_NATIVE_DENY: list = [
    # WhatsApp / Meta infrastructure — covers all fallback CDN hops
    "whatsapp.net",
    "whatsapp.com",
    # NOTE: fbcdn.net entries are intentionally NOT in native deny to avoid
    # breaking general Facebook-related group categories. WhatsApp uses fbcdn
    # only when explicitly blocked via group app-blocks.
]

# ---------------------------------------------------------------------------
# DNS-over-HTTPS Provider Catalogue
# ---------------------------------------------------------------------------
DOH_PROVIDERS = {
    "cloudflare": {
        "label": "Cloudflare",
        "doh_url": "https://1.1.1.1/dns-query",
        "fallback_ips": ["1.1.1.1", "1.0.0.1"],
        "description": "Fast, privacy-first resolver. No logging, GDPR compliant.",
        "icon": "mdi-shield-check",
    },
    "google": {
        "label": "Google",
        "doh_url": "https://8.8.8.8/dns-query",
        "fallback_ips": ["8.8.8.8", "8.8.4.4"],
        "description": "Highly reliable with global infrastructure.",
        "icon": "mdi-google",
    },
    "quad9": {
        "label": "Quad9",
        "doh_url": "https://9.9.9.9/dns-query",
        "fallback_ips": ["9.9.9.9", "149.112.112.112"],
        "description": "Privacy-focused with threat blocking. Non-profit operated.",
        "icon": "mdi-security",
    },
    "nextdns": {
        "label": "NextDNS",
        "doh_url": "https://dns.nextdns.io/dns-query",
        "fallback_ips": ["45.90.28.0", "45.90.30.0"],
        "description": "Configurable cloud DNS with analytics.",
        "icon": "mdi-dns",
    },
    "adguard": {
        "label": "AdGuard DNS",
        "doh_url": "https://dns.adguard-dns.com/dns-query",
        "fallback_ips": ["94.140.14.14", "94.140.15.15"],
        "description": "Ad and tracker blocking at DNS level.",
        "icon": "mdi-block-helper",
    },
    "custom": {
        "label": "Custom IPs",
        "doh_url": None,
        "fallback_ips": [],
        "description": "Manually specify IP addresses. Uses plain unencrypted UDP/TCP.",
        "icon": "mdi-pencil",
    },
}

# Caches
CLIENTS_CACHE = []
CUSTOM_RULES_CACHE = {}  # group_id -> {"allow": set(), "deny": set(), "allow_regex": list(), "deny_regex": list()}
ADLIST_EXCEPTIONS_CACHE = {}  # group_id -> set(domains) from upstream @@|| rules
DNS_CACHE = {}          # (qtype, qname, group_id) -> (reply_bytes, expire_time, is_blocked)
MAX_DNS_CACHE_SIZE = 10000
UPSTREAM_DNS_CACHE = []
UPSTREAM_DNS_PROVIDER_CACHE = "cloudflare"  # active provider key
LOCAL_DNS_CACHE = {}    # domain -> { 'A': [ip1], 'AAAA': [ip2] }

# Premium & Parental Caches
PREMIUM_ACTIVE = False
DOWNTIME_SCHED_CACHE = {}  # group_id -> list of schedules
GROUP_APP_BLOCKS_CACHE = {} # group_id -> {category: set of app_names}

# Global State & DNS Shield Protections
BLOCKING_DISABLED_UNTIL = 0.0
PRIVACY_MODE = 0
CNAME_CLOAKING_ENABLED = True
BLOCK_DOH_CANARY = True
SAFESEARCH_ENABLED = False

# Browser DoH / Private DNS auto-upgrade canary domains
DOH_CANARY_DOMAINS = {
    "use-application-dns.net",
    "_dns.resolver.arpa",
    "resolver.arpa",
}

# SafeSearch enforcement mappings
GOOGLE_SAFESEARCH_RE = re.compile(
    r"^(www\.)?google\.(com|ad|ae|al|am|as|at|az|ba|be|bf|bg|bi|bj|bs|bt|by|ca|cat|cd|cf|cg|ch|ci|cl|cm|cn|"
    r"co\.[a-z]{2}|com\.[a-z]{2,3}|cv|cz|de|dj|dk|dm|dz|ee|es|fi|fm|fr|ga|ge|gg|gl|gm|gp|gr|gy|hn|hr|ht|hu|"
    r"ie|im|iq|is|it|je|jo|kg|ki|kz|la|li|lk|lt|lu|lv|md|me|mg|mk|ml|mn|ms|mu|mv|mw|ne|nl|no|nr|nu|pl|pn|ps|"
    r"pt|ro|rs|ru|rw|sc|se|sh|si|sk|sm|sn|so|sr|st|td|tg|tk|tl|tm|tn|to|tt|vg|vu|ws)$"
)
SAFESEARCH_HOSTS = {
    "www.bing.com": {"A": ["204.79.197.220"], "AAAA": []},
    "bing.com": {"A": ["204.79.197.220"], "AAAA": []},
    "duckduckgo.com": {"A": ["52.142.124.215"], "AAAA": []},
    "www.duckduckgo.com": {"A": ["52.142.124.215"], "AAAA": []},
    "start.duckduckgo.com": {"A": ["52.142.124.215"], "AAAA": []},
    "safe.duckduckgo.com": {"A": ["52.142.124.215"], "AAAA": []},
    "www.youtube.com": {"A": ["216.239.38.119"], "AAAA": ["2001:4860:4802:32::77"]},
    "m.youtube.com": {"A": ["216.239.38.119"], "AAAA": ["2001:4860:4802:32::77"]},
    "youtubei.googleapis.com": {"A": ["216.239.38.119"], "AAAA": ["2001:4860:4802:32::77"]},
    "youtube.googleapis.com": {"A": ["216.239.38.119"], "AAAA": ["2001:4860:4802:32::77"]},
    "www.youtube-nocookie.com": {"A": ["216.239.38.119"], "AAAA": ["2001:4860:4802:32::77"]},
}

# Shared httpx AsyncClient for DoH (created lazily on first use)
_DOH_CLIENT: httpx.AsyncClient = None

# Bounded log queue for non-blocking database writes (protects 512MB RAM under query floods)
log_queue = asyncio.Queue(maxsize=5000)


def _cache_dns_response(cache_key: tuple, value: tuple, now: float):
    """Insert into DNS_CACHE with bounded capacity to prevent OOM during random-subdomain floods."""
    if len(DNS_CACHE) >= MAX_DNS_CACHE_SIZE and cache_key not in DNS_CACHE:
        expired = [k for k, v in DNS_CACHE.items() if now >= v[1]]
        for k in expired:
            DNS_CACHE.pop(k, None)
        if len(DNS_CACHE) >= MAX_DNS_CACHE_SIZE:
            # Evict ~10% oldest inserted entries
            evict_count = max(1, MAX_DNS_CACHE_SIZE // 10)
            for k in list(DNS_CACHE.keys())[:evict_count]:
                DNS_CACHE.pop(k, None)
    DNS_CACHE[cache_key] = value


def reload_clients_cache():
    """Load and cache clients from database for O(1) matching."""
    global CLIENTS_CACHE
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT c.ip_or_cidr, c.group_id, g.name as group_name, c.name as client_name 
            FROM clients c 
            JOIN groups g ON c.group_id = g.id
        """)
        rows = cursor.fetchall()
        conn.close()
        
        new_cache = []
        for r in rows:
            ip_str = r["ip_or_cidr"].strip()
            try:
                if '/' in ip_str:
                    network = ipaddress.ip_network(ip_str, strict=False)
                    new_cache.append({
                        "network": network,
                        "is_cidr": True,
                        "group_id": r["group_id"],
                        "group_name": r["group_name"],
                        "client_name": r["client_name"]
                    })
                else:
                    addr = ipaddress.ip_address(ip_str)
                    new_cache.append({
                        "address": addr,
                        "is_cidr": False,
                        "group_id": r["group_id"],
                        "group_name": r["group_name"],
                        "client_name": r["client_name"]
                    })
            except Exception as e:
                logger.error(f"Error parsing client IP/CIDR '{ip_str}': {e}")
        CLIENTS_CACHE = new_cache
        logger.info(f"Loaded {len(CLIENTS_CACHE)} clients into IP cache.")
    except Exception as e:
        logger.error(f"Failed to reload clients cache: {e}")

def reload_custom_rules_cache():
    """Load and cache custom allow/deny rules from database, compiling RegEx patterns."""
    global CUSTOM_RULES_CACHE
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT group_id, domain, type, is_regex FROM custom_rules WHERE enabled = 1")
        rows = cursor.fetchall()
        conn.close()
        
        new_cache = {}
        for r in rows:
            g_id = r["group_id"]
            d = r["domain"].strip().lower()
            rtype = r["type"]  # 'allow' or 'deny'
            is_reg = bool(r["is_regex"])
            
            if g_id not in new_cache:
                new_cache[g_id] = {"allow": set(), "deny": set(), "allow_regex": [], "deny_regex": []}
                
            if is_reg:
                try:
                    # Support simple wildcards (e.g. *.doubleclick.net) by converting to standard regex
                    if '*' in d:
                        escaped = re.escape(d).replace(r'\*', '.*')
                        regex_str = f"^{escaped}$"
                    else:
                        regex_str = d
                    compiled = re.compile(regex_str)
                    new_cache[g_id][f"{rtype}_regex"].append(compiled)
                except Exception as ex:
                    logger.error(f"Error compiling regex rule '{d}' for group {g_id}: {ex}")
            else:
                new_cache[g_id][rtype].add(d)
                
        CUSTOM_RULES_CACHE = new_cache
        logger.info(f"Loaded custom rules cache for {len(CUSTOM_RULES_CACHE)} groups.")
    except Exception as e:
        logger.error(f"Failed to reload custom rules cache: {e}")

def reload_local_dns_cache():
    """Load and cache custom local DNS records from database."""
    global LOCAL_DNS_CACHE
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT domain, ip_address, record_type FROM local_dns_records WHERE enabled = 1")
        rows = cursor.fetchall()
        conn.close()
        
        new_cache = {}
        for r in rows:
            domain = r["domain"].strip().lower()
            ip = r["ip_address"].strip()
            rtype = r["record_type"].strip().upper()
            if domain not in new_cache:
                new_cache[domain] = {"A": [], "AAAA": []}
            if rtype in ("A", "AAAA"):
                new_cache[domain][rtype].append(ip)
        LOCAL_DNS_CACHE = new_cache
        logger.info(f"Loaded {len(LOCAL_DNS_CACHE)} local DNS records.")
    except Exception as e:
        logger.error(f"Failed to reload local DNS cache: {e}")

def reload_privacy_mode():
    """Load and cache privacy mode setting from database."""
    global PRIVACY_MODE
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = 'privacy_mode'")
        row = cursor.fetchone()
        conn.close()
        if row and row["value"]:
            PRIVACY_MODE = int(row["value"])
        else:
            PRIVACY_MODE = 0
        logger.info(f"Loaded privacy mode: {PRIVACY_MODE}")
    except Exception as e:
        logger.error(f"Failed to reload privacy mode: {e}")
        PRIVACY_MODE = 0


def reload_adlist_exceptions_cache():
    """Load upstream @@|| exception domains per group into memory for O(1) resolution."""
    global ADLIST_EXCEPTIONS_CACHE
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT group_id, domain FROM compiled_exceptions")
        rows = cursor.fetchall()
        conn.close()

        new_cache = {}
        for r in rows:
            gid = r["group_id"]
            if gid not in new_cache:
                new_cache[gid] = set()
            new_cache[gid].add(r["domain"].strip().lower())
        ADLIST_EXCEPTIONS_CACHE = new_cache
        total_exc = sum(len(v) for v in new_cache.values())
        logger.info(f"Loaded {total_exc} upstream adlist exceptions across {len(new_cache)} groups.")
    except Exception as e:
        logger.debug(f"Could not reload adlist exceptions cache: {e}")
        ADLIST_EXCEPTIONS_CACHE = {}


def reload_dns_shield_settings():
    """Load CNAME cloaking, DoH canary blocking, and SafeSearch settings from database."""
    global CNAME_CLOAKING_ENABLED, BLOCK_DOH_CANARY, SAFESEARCH_ENABLED
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT key, value FROM settings WHERE key IN ('cname_cloaking_enabled', 'block_doh_canary', 'safesearch_enabled')"
        )
        rows = {r["key"]: r["value"] for r in cursor.fetchall()}
        conn.close()

        CNAME_CLOAKING_ENABLED = rows.get("cname_cloaking_enabled", "1") == "1"
        BLOCK_DOH_CANARY = rows.get("block_doh_canary", "1") == "1"
        SAFESEARCH_ENABLED = rows.get("safesearch_enabled", "0") == "1"
        logger.info(
            f"Loaded DNS Shield settings: cname_cloaking={CNAME_CLOAKING_ENABLED}, "
            f"block_doh_canary={BLOCK_DOH_CANARY}, safesearch={SAFESEARCH_ENABLED}"
        )
    except Exception as e:
        logger.error(f"Failed to reload DNS shield settings: {e}")


def reload_blocking_pause_state():
    """Restore persisted pause timer across service restarts."""
    global BLOCKING_DISABLED_UNTIL
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = 'blocking_disabled_until'")
        row = cursor.fetchone()
        conn.close()
        if row and row["value"]:
            until = float(row["value"])
            BLOCKING_DISABLED_UNTIL = until if until > time.time() else 0.0
        else:
            BLOCKING_DISABLED_UNTIL = 0.0
    except Exception as e:
        logger.error(f"Failed to reload blocking pause state: {e}")
        BLOCKING_DISABLED_UNTIL = 0.0

def reload_upstream_dns_cache():
    """Load and cache upstream DNS servers from database settings or fallback."""
    global UPSTREAM_DNS_CACHE
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = 'upstream_dns'")
        row = cursor.fetchone()
        conn.close()
        if row and row["value"]:
            servers = [s.strip() for s in row["value"].replace(',', ' ').split() if s.strip()]
            if servers:
                UPSTREAM_DNS_CACHE = servers
                logger.info(f"Loaded upstream DNS servers from settings: {UPSTREAM_DNS_CACHE}")
                return
    except Exception as e:
        logger.error(f"Failed to load upstream DNS from database: {e}")
        
    # Fallback to environment variable / default config
    servers = [s.strip() for s in UPSTREAM_DNS.replace(',', ' ').split() if s.strip()]
    UPSTREAM_DNS_CACHE = servers if servers else ["1.1.1.1"]
    logger.info(f"Loaded fallback upstream DNS servers: {UPSTREAM_DNS_CACHE}")


def reload_upstream_dns_provider_cache():
    """Load and cache the active upstream DNS provider key from database settings or fallback."""
    global UPSTREAM_DNS_PROVIDER_CACHE
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = 'upstream_dns_provider'")
        row = cursor.fetchone()
        conn.close()
        if row and row["value"] and row["value"] in DOH_PROVIDERS:
            UPSTREAM_DNS_PROVIDER_CACHE = row["value"]
            logger.info(f"Loaded upstream DNS provider from settings: {UPSTREAM_DNS_PROVIDER_CACHE}")
            return
    except Exception as e:
        logger.error(f"Failed to load upstream DNS provider from database: {e}")
    # Fallback to environment variable / default config
    UPSTREAM_DNS_PROVIDER_CACHE = UPSTREAM_DNS_PROVIDER if UPSTREAM_DNS_PROVIDER in DOH_PROVIDERS else "cloudflare"
    logger.info(f"Loaded fallback upstream DNS provider: {UPSTREAM_DNS_PROVIDER_CACHE}")


def _get_doh_client() -> httpx.AsyncClient:
    """Return (and lazily create) the shared httpx AsyncClient for DoH requests."""
    global _DOH_CLIENT
    if _DOH_CLIENT is None or _DOH_CLIENT.is_closed:
        _DOH_CLIENT = httpx.AsyncClient(
            http2=True,
            timeout=httpx.Timeout(3.0),
            headers={"accept": "application/dns-message"},
        )
    return _DOH_CLIENT


async def forward_dns_doh(data: bytes, provider_key: str = None) -> bytes:
    """
    Forward a raw DNS wire-format query to the configured DoH provider using
    HTTPS POST with content-type application/dns-message.
    Falls back to plain UDP if the DoH request fails.
    """
    global UPSTREAM_DNS_PROVIDER_CACHE, UPSTREAM_DNS_CACHE
    if provider_key is None:
        provider_key = UPSTREAM_DNS_PROVIDER_CACHE

    provider = DOH_PROVIDERS.get(provider_key)
    if not provider or not provider["doh_url"]:
        # Custom or unknown — fall back to plain UDP
        return await forward_dns_udp(data)

    doh_url = provider["doh_url"]
    try:
        client = _get_doh_client()
        response = await client.post(
            doh_url,
            content=data,
            headers={"content-type": "application/dns-message"},
        )
        if response.status_code == 200:
            return response.content
        logger.warning(f"DoH provider {provider_key} returned HTTP {response.status_code}; falling back to UDP")
    except Exception as e:
        logger.warning(f"DoH request to {doh_url} failed ({e}); falling back to UDP")

    # Transparent fallback: use the provider's known IPs over plain UDP
    fallback_ips = provider.get("fallback_ips") or UPSTREAM_DNS_CACHE
    return await forward_dns_udp(data, upstreams=fallback_ips)

def reload_premium_cache():
    """Check and cache premium activation status from database."""
    global PREMIUM_ACTIVE
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = 'premium_license_status'")
        row = cursor.fetchone()
        
        is_active = False
        if row and row["value"] == "active":
            is_active = True
            
        cursor.execute("SELECT value FROM settings WHERE key = 'premium_license_expires_at'")
        exp_row = cursor.fetchone()
        conn.close()
        
        if is_active and exp_row and exp_row["value"]:
            try:
                val = exp_row["value"].strip()
                if val.endswith("Z"):
                    val = val[:-1] + "+00:00"
                expires_at = datetime.fromisoformat(val)
                if datetime.now(expires_at.tzinfo) > expires_at:
                    is_active = False
                    logger.warning("Cached premium license expired locally.")
            except Exception as e:
                logger.error(f"Error parsing premium expiration: {e}")
                
        PREMIUM_ACTIVE = is_active
        logger.info(f"Loaded premium status cache: {PREMIUM_ACTIVE}")
    except Exception as e:
        logger.error(f"Failed to reload premium status cache: {e}")
        PREMIUM_ACTIVE = False

def reload_parental_rules_cache():
    """Load downtime schedules and app blocks into memory cache."""
    global DOWNTIME_SCHED_CACHE, GROUP_APP_BLOCKS_CACHE
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, group_id, name, start_time, end_time, days_of_week, blocked_categories, enabled FROM downtime_schedules WHERE enabled = 1")
        sched_rows = cursor.fetchall()
        new_sched = {}
        for r in sched_rows:
            g_id = r["group_id"]
            if g_id not in new_sched:
                new_sched[g_id] = []
            
            days = {d.strip() for d in r["days_of_week"].split(",") if d.strip()}
            
            cats = None
            if r["blocked_categories"]:
                try:
                    cats = json.loads(r["blocked_categories"])
                except Exception:
                    cats = []
                    
            new_sched[g_id].append({
                "name": r["name"],
                "start_time": r["start_time"],
                "end_time": r["end_time"],
                "days_of_week": days,
                "blocked_categories": cats
            })
        DOWNTIME_SCHED_CACHE = new_sched
        
        cursor.execute("SELECT group_id, category, app_name, enabled FROM group_app_blocks WHERE enabled = 1")
        block_rows = cursor.fetchall()
        new_blocks = {}
        for r in block_rows:
            g_id = r["group_id"]
            cat = r["category"]
            app = r["app_name"]
            
            if g_id not in new_blocks:
                new_blocks[g_id] = {}
            if cat not in new_blocks[g_id]:
                new_blocks[g_id][cat] = set()
                
            new_blocks[g_id][cat].add(app)
            
        GROUP_APP_BLOCKS_CACHE = new_blocks
        logger.info(f"Loaded {len(DOWNTIME_SCHED_CACHE)} groups' schedules and {len(GROUP_APP_BLOCKS_CACHE)} groups' app blocks.")
        conn.close()
    except Exception as e:
        logger.error(f"Failed to reload parental rules cache: {e}")

def _domain_matches_pattern(domain: str, pattern: str) -> bool:
    """
    Match a domain against a pattern entry.
    Patterns prefixed with "*." match any subdomain of the base domain.
    Exact patterns match only the bare domain itself.
    Examples:
        "*.whatsapp.net" matches "e3.whatsapp.net" and "media.whatsapp.net"
        "whatsapp.net"   matches "whatsapp.net" exactly
    """
    if pattern.startswith("*."):
        base = pattern[2:]  # strip the leading "*."
        return domain == base or domain.endswith("." + base)
    else:
        return domain == pattern or domain.endswith("." + pattern)


def is_domain_in_category(category: str, app_name: str, domains: list) -> bool:
    """Check if any of the checked domains match the specified category/app.
    Supports wildcard patterns prefixed with '*.'"""
    if category not in COMPILED_EXACT:
        return False
        
    exact = COMPILED_EXACT[category].get(app_name)
    if exact is None:
        return False
        
    suffix = COMPILED_SUFFIX[category][app_name]

    for d in domains:
        if d in exact or d.endswith(suffix):
            return True

    return False

def check_parental_controls(group_id: int, domains: list) -> tuple[bool, str]:
    """
    Check if the requested domains are blocked by active downtime schedules or category blocks.
    Returns (is_blocked, status_message)
    """
    global PREMIUM_ACTIVE
    if not PREMIUM_ACTIVE:
        return False, None

    now_dt = datetime.now()
    current_time_str = now_dt.strftime("%H:%M")
    current_day = now_dt.strftime("%a")
    
    schedules = DOWNTIME_SCHED_CACHE.get(group_id, [])
    for sched in schedules:
        if current_day in sched["days_of_week"]:
            start = sched["start_time"]
            end = sched["end_time"]
            
            in_downtime = False
            if start <= end:
                in_downtime = (start <= current_time_str <= end)
            else:
                in_downtime = (current_time_str >= start or current_time_str <= end)
                
            if in_downtime:
                if not sched["blocked_categories"]:
                    return True, "Blocked (Downtime: Total)"
                
                for cat in sched["blocked_categories"]:
                    if is_domain_in_category(cat, "all", domains):
                        return True, f"Blocked (Downtime: {cat.capitalize()})"
                        
    group_blocks = GROUP_APP_BLOCKS_CACHE.get(group_id, {})
    for cat, apps in group_blocks.items():
        for app in apps:
            if is_domain_in_category(cat, app, domains):
                return True, f"Blocked ({cat.capitalize()}: {app.capitalize() if app != 'all' else 'All'})"
                
    return False, None

def get_client_info(client_ip: str) -> tuple:
    """Find group and client details for an incoming client IP."""
    try:
        addr = ipaddress.ip_address(client_ip)
    except Exception:
        return 1, "Default", "Unknown Client"
        
    # 1. Match exact IP
    for c in CLIENTS_CACHE:
        if not c["is_cidr"] and c["address"] == addr:
            return c["group_id"], c["group_name"], c["client_name"]
            
    # 2. Match CIDR blocks
    for c in CLIENTS_CACHE:
        if c["is_cidr"] and addr in c["network"]:
            return c["group_id"], c["group_name"], c["client_name"]
            
    return 1, "Default", client_ip  # Fallback to Default group

def get_domains_to_check(qname: str) -> list:
    """Break a domain down to its parent domains (e.g. sub.example.com -> [sub.example.com, example.com])."""
    parts = qname.split('.')
    domains = []
    # Check parent domains, stopping before TLD (e.g. check "example.com" but not "com")
    for i in range(len(parts) - 1):
        domains.append(".".join(parts[i:]))
    return domains

def is_domain_in_blocklist(group_id: int, domains: list) -> bool:
    """Check if any of the domains are in the compiled blocklist for the group."""
    if not domains:
        return False
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        placeholders = ",".join("?" for _ in domains)
        query = f"SELECT 1 FROM compiled_blocks WHERE group_id = ? AND domain IN ({placeholders}) LIMIT 1"
        cursor.execute(query, [group_id] + domains)
        row = cursor.fetchone()
        conn.close()
        return row is not None
    except Exception as e:
        logger.error(f"Blocklist check error: {e}")
        return False

def get_min_ttl(record: dnslib.DNSRecord) -> int:
    """Extract the minimum TTL from the answers/authority sections of a DNS response."""
    ttls = [rr.ttl for rr in record.rr if rr.ttl > 0]
    ttls += [rr.ttl for rr in record.auth if rr.ttl > 0]
    ttls += [rr.ttl for rr in record.ar if rr.ttl > 0]
    return min(ttls) if ttls else 60

def forward_dns_udp_sync(data: bytes, upstream: str, timeout: float = 2.0) -> bytes:
    """Synchronous socket lookup for forwarding UDP DNS queries."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(data, (upstream, 53))
        resp, _ = sock.recvfrom(4096)
        return resp
    except Exception:
        return None
    finally:
        sock.close()

async def forward_dns_udp(data: bytes, upstreams: list = None) -> bytes:
    """Forward query to multiple upstream UDP DNS servers in parallel, returning the first non-None response."""
    if upstreams is None:
        upstreams = UPSTREAM_DNS_CACHE
    if not upstreams:
        return None
    loop = asyncio.get_running_loop()
    tasks = [
        loop.run_in_executor(None, forward_dns_udp_sync, data, upstream)
        for upstream in upstreams
    ]
    for future in asyncio.as_completed(tasks):
        try:
            res = await future
            if res is not None:
                return res
        except Exception:
            pass
    return None

async def forward_dns_tcp(data: bytes, upstreams: list = None, timeout: float = 2.0) -> bytes:
    """Forward TCP DNS query to multiple upstream DNS servers in parallel, returning the first non-None response."""
    if upstreams is None:
        upstreams = UPSTREAM_DNS_CACHE
    if not upstreams:
        return None

    async def forward_single_tcp(upstream: str) -> bytes:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(upstream, 53),
                timeout=timeout
            )
            req_len = len(data).to_bytes(2, byteorder='big')
            writer.write(req_len + data)
            await writer.drain()
            
            len_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            length = int.from_bytes(len_bytes, byteorder='big')
            resp_data = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
            
            writer.close()
            await writer.wait_closed()
            return resp_data
        except Exception as e:
            logger.debug(f"TCP DNS forwarding failed to {upstream}: {e}")
            return None

    tasks = [asyncio.create_task(forward_single_tcp(upstream)) for upstream in upstreams]
    first_res = None
    try:
        for future in asyncio.as_completed(tasks):
            try:
                res = await future
                if res is not None:
                    first_res = res
                    break
            except Exception:
                pass
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
    return first_res

def create_sinkhole_response(record: dnslib.DNSRecord, qname: str, qtype_str: str) -> bytes:
    """Create a fast sinkhole DNS response (0.0.0.0 for A, :: for AAAA, NODATA for HTTPS/SVCB)."""
    reply = record.reply()

    if qtype_str == "A":
        reply.add_answer(dnslib.RR(
            rname=record.q.qname,
            rtype=dnslib.QTYPE.A,
            rclass=1,
            ttl=300,
            rdata=dnslib.A("0.0.0.0")
        ))
    elif qtype_str == "AAAA":
        reply.add_answer(dnslib.RR(
            rname=record.q.qname,
            rtype=dnslib.QTYPE.AAAA,
            rclass=1,
            ttl=300,
            rdata=dnslib.AAAA("::")
        ))
    elif qtype_str in ("HTTPS", "SVCB", "TYPE65", "TYPE64"):
        # Return NOERROR with empty answer (NODATA) per RFC 9460 so modern browsers
        # do not misinterpret NXDOMAIN while A/AAAA return 0.0.0.0 / ::.
        pass
    else:
        reply.header.rcode = dnslib.RCODE.NXDOMAIN

    return reply.pack()


def create_nxdomain_response(record: dnslib.DNSRecord) -> bytes:
    """Create a pure NXDOMAIN DNS response (used for DoH canary signalling)."""
    reply = record.reply()
    reply.header.rcode = dnslib.RCODE.NXDOMAIN
    return reply.pack()


def create_redirect_response(record: dnslib.DNSRecord, qname: str, qtype_str: str,
                             redirect_ip: str) -> bytes:
    """
    Create a DNS response that resolves a blocked domain to the Pi's own IP
    so that HTTP/HTTPS browser connections land on ZeroSink's web server
    and receive a context-aware blockpage instead of a browser error.
    Only used for Parental Control / Custom Rule blocks; adlist blocks use 0.0.0.0 sinkhole.
    """
    reply = record.reply()
    if qtype_str == "A":
        reply.add_answer(dnslib.RR(
            rname=record.q.qname,
            rtype=dnslib.QTYPE.A,
            rclass=1,
            ttl=10,  # Short TTL so the block can be released quickly
            rdata=dnslib.A(redirect_ip)
        ))
    elif qtype_str in ("AAAA", "HTTPS", "SVCB", "TYPE65", "TYPE64"):
        # Return NOERROR with empty answer (NODATA) so clients fall back cleanly to A
        pass
    else:
        reply.header.rcode = dnslib.RCODE.NXDOMAIN
    return reply.pack()


def flush_dns_cache():
    """Immediately clear the entire in-memory DNS cache.
    Called whenever a CRUD operation modifies custom rules, downtime schedules,
    or app-block toggles so that the next packet sees the live DB state."""
    global DNS_CACHE
    count = len(DNS_CACHE)
    DNS_CACHE.clear()
    logger.info(f"DNS cache flushed ({count} entries invalidated) due to rule change.")

def is_blocking_disabled() -> bool:
    global BLOCKING_DISABLED_UNTIL
    return time.time() < BLOCKING_DISABLED_UNTIL

def create_local_dns_response(record: dnslib.DNSRecord, ips: list, qtype_str: str) -> bytes:
    reply = record.reply()
    for ip in ips:
        if qtype_str == "A":
            reply.add_answer(dnslib.RR(
                rname=record.q.qname,
                rtype=dnslib.QTYPE.A,
                rclass=1,
                ttl=300,
                rdata=dnslib.A(ip)
            ))
        elif qtype_str == "AAAA":
            reply.add_answer(dnslib.RR(
                rname=record.q.qname,
                rtype=dnslib.QTYPE.AAAA,
                rclass=1,
                ttl=300,
                rdata=dnslib.AAAA(ip)
            ))
    return reply.pack()

# ---------------------------------------------------------------------------
# Web-browser port detection — determines if a block should redirect vs sink
# ---------------------------------------------------------------------------
# DNS queries do NOT carry the destination port of the original HTTP request.
# However, we can heuristically identify web-browsing queries by checking
# whether the queried domain is a plain resolvable hostname (not an internal
# infrastructure name like NTP or SMTP servers). We use the record type:
#   A / AAAA queries for hostnames with a public TLD → likely web traffic.
# We also maintain a small blocklist-wide flag: _WEB_QUERY_TYPES captures
# query types that browsers exclusively issue for web navigation.
_WEB_QTYPE_REDIRECT = {"A", "AAAA", "HTTPS", "SVCB", "TYPE65", "TYPE64"}


def _get_safesearch_ips(qname: str) -> dict:
    """Return SafeSearch VIP mapping {'A': [...], 'AAAA': [...]} if qname is a supported search engine."""
    if qname in SAFESEARCH_HOSTS:
        return SAFESEARCH_HOSTS[qname]
    if GOOGLE_SAFESEARCH_RE.match(qname):
        return {"A": ["216.239.38.120"], "AAAA": ["2001:4860:4802:32::78"]}
    return None


def _is_domain_blocked_for_group(group_id: int, target_domain: str, custom_rules: dict) -> tuple[bool, str, str]:
    """
    Evaluate a domain (or CNAME target) against a group's parental controls,
    custom blacklist, upstream adlist exceptions, and compiled blocklists.
    Returns (is_blocked, status_label, reason_type).
    """
    hierarchy = get_domains_to_check(target_domain)
    if not hierarchy:
        return False, None, None

    # 1. Parental controls (downtime and category blocks)
    is_parental_blocked, parental_status = check_parental_controls(group_id, hierarchy)
    if is_parental_blocked:
        reason = "schedule" if (parental_status and "Downtime" in parental_status) else "custom"
        return True, parental_status, reason

    # 2. Custom blacklist (exact & regex) — always overrides upstream @@|| exceptions
    deny_set = custom_rules.get("deny", set())
    deny_regex = custom_rules.get("deny_regex", [])
    blacklisted = not deny_set.isdisjoint(hierarchy)
    if not blacklisted and deny_regex:
        blacklisted = any(pattern.search(target_domain) for pattern in deny_regex)
    if blacklisted:
        return True, "Blocked", "custom"

    # 3. Upstream adlist @@|| exceptions
    group_exceptions = ADLIST_EXCEPTIONS_CACHE.get(group_id)
    if group_exceptions and not group_exceptions.isdisjoint(hierarchy):
        return False, None, None

    # 4. Compiled adlists -> fast 0.0.0.0 sinkhole ('adlist')
    if is_domain_in_blocklist(group_id, hierarchy):
        return True, "Blocked", "adlist"

    return False, None, None


async def resolve_dns(data: bytes, client_ip: str, protocol: str) -> bytes:
    """
    Main DNS query resolver.
    Checks rules, enforces DoH canary / SafeSearch / CNAME-cloaking shields,
    manages bounded TTL caching, and forwards allowed queries upstream.
    """
    start_time = time.time()
    try:
        record = dnslib.DNSRecord.parse(data)
    except Exception as e:
        logger.warning(f"Could not parse DNS query from {client_ip}: {e}")
        return None

    if not record.questions:
        return None

    q = record.questions[0]
    qname = str(q.qname).strip('.').lower()
    qtype_str = str(dnslib.QTYPE.get(q.qtype))

    # 1. Resolve client group
    group_id, group_name, client_name = get_client_info(client_ip)

    # 2. Check cache first
    cache_key = (q.qtype, qname, group_id)
    now = time.time()
    if cache_key in DNS_CACHE:
        cached_data, expire_time, is_blocked = DNS_CACHE[cache_key]
        if now < expire_time:
            cached_record = dnslib.DNSRecord.parse(cached_data)
            cached_record.header.id = record.header.id
            reply_bytes = cached_record.pack()

            status = "Blocked (Cached)" if is_blocked else "Allowed (Cached)"
            reply_time = (time.time() - start_time) * 1000.0
            log_query(client_ip, client_name, qname, qtype_str, status, group_name, reply_time)
            return reply_bytes
        else:
            DNS_CACHE.pop(cache_key, None)

    # Intercept Local DNS Records (A/AAAA)
    if qname in LOCAL_DNS_CACHE:
        records_for_domain = LOCAL_DNS_CACHE[qname]
        if qtype_str in records_for_domain and records_for_domain[qtype_str]:
            reply_bytes = create_local_dns_response(record, records_for_domain[qtype_str], qtype_str)
            status = "Allowed (Local DNS)"
            _cache_dns_response(cache_key, (reply_bytes, now + 300, False), now)
            reply_time = (time.time() - start_time) * 1000.0
            log_query(client_ip, client_name, qname, qtype_str, status, group_name, reply_time)
            return reply_bytes
        elif qtype_str in ("AAAA", "HTTPS", "SVCB", "TYPE65", "TYPE64") and (records_for_domain.get("A") or records_for_domain.get("AAAA")):
            # Return NODATA for AAAA/HTTPS when a local DNS host has an A record so clients don't leak upstream
            reply_bytes = record.reply().pack()
            status = "Allowed (Local DNS)"
            _cache_dns_response(cache_key, (reply_bytes, now + 300, False), now)
            reply_time = (time.time() - start_time) * 1000.0
            log_query(client_ip, client_name, qname, qtype_str, status, group_name, reply_time)
            return reply_bytes

    # 3. Form domain match hierarchy & check custom whitelist
    domains_to_check = get_domains_to_check(qname)
    custom_rules = CUSTOM_RULES_CACHE.get(group_id, {"allow": set(), "deny": set(), "allow_regex": [], "deny_regex": []})
    allow_set = custom_rules.get("allow", set())
    allow_regex = custom_rules.get("allow_regex", [])

    whitelisted = not allow_set.isdisjoint(domains_to_check)
    if not whitelisted and allow_regex:
        whitelisted = any(pattern.search(qname) for pattern in allow_regex)

    status = None
    reply_bytes = None
    block_reason_type = None  # "adlist" | "custom" | "schedule" | "canary" | None

    if is_blocking_disabled():
        status = "Allowed (Bypassed)"
    elif whitelisted:
        status = "Allowed (Whitelist)"
    else:
        # 4a. Browser DoH Bypass Canary Protection (Mozilla use-application-dns.net & RFC 9462 DDR)
        if BLOCK_DOH_CANARY and not DOH_CANARY_DOMAINS.isdisjoint(domains_to_check or [qname]):
            reply_bytes = create_nxdomain_response(record)
            status = "Blocked (DoH Canary)"
            _cache_dns_response(cache_key, (reply_bytes, now + 300, True), now)
            reply_time = (time.time() - start_time) * 1000.0
            log_query(client_ip, client_name, qname, qtype_str, status, group_name, reply_time)
            return reply_bytes

        # 4b. Evaluate Parental Controls, Custom Blacklist, Upstream Exceptions, and Adlists
        is_blocked, block_status, reason_type = _is_domain_blocked_for_group(group_id, qname, custom_rules)
        if is_blocked:
            status = block_status
            block_reason_type = reason_type

        # 4c. Network-Wide SafeSearch Enforcement (if domain is not blocked)
        if not is_blocked and SAFESEARCH_ENABLED:
            ss_ips = _get_safesearch_ips(qname)
            if ss_ips is not None:
                if qtype_str in ("A", "AAAA") and ss_ips.get(qtype_str):
                    reply_bytes = create_local_dns_response(record, ss_ips[qtype_str], qtype_str)
                    status = "Allowed (SafeSearch)"
                    _cache_dns_response(cache_key, (reply_bytes, now + 300, False), now)
                    reply_time = (time.time() - start_time) * 1000.0
                    log_query(client_ip, client_name, qname, qtype_str, status, group_name, reply_time)
                    return reply_bytes
                elif qtype_str in ("AAAA", "HTTPS", "SVCB", "TYPE65", "TYPE64"):
                    # Return NODATA so browsers use the enforced SafeSearch IPv4/IPv6 VIP without ECH bypass
                    reply_bytes = record.reply().pack()
                    status = "Allowed (SafeSearch)"
                    _cache_dns_response(cache_key, (reply_bytes, now + 300, False), now)
                    reply_time = (time.time() - start_time) * 1000.0
                    log_query(client_ip, client_name, qname, qtype_str, status, group_name, reply_time)
                    return reply_bytes

    # 5. Handle block
    if status and status.startswith("Blocked"):
        # Adlist blocks always receive an instant 0.0.0.0 / :: sinkhole (300s TTL) so ad slots collapse
        # immediately without opening TCP sockets to the Pi Zero web server.
        # Parental Control & Custom Blacklist blocks use the context-aware blockpage redirect (10s TTL).
        use_blockpage_redirect = (
            block_reason_type in ("custom", "schedule")
            and qtype_str in _WEB_QTYPE_REDIRECT
            and "." in qname
            and not qname.replace(".", "").isdigit()
            and BLOCK_REDIRECT_IP
            and BLOCK_REDIRECT_IP != "127.0.0.1"
        )

        if use_blockpage_redirect:
            reply_bytes = create_redirect_response(record, qname, qtype_str, BLOCK_REDIRECT_IP)
            _cache_dns_response(cache_key, (reply_bytes, now + 10, True), now)
            logger.debug(f"Block redirect: {qname} -> {BLOCK_REDIRECT_IP} ({block_reason_type})")
        else:
            reply_bytes = create_sinkhole_response(record, qname, qtype_str)
            _cache_dns_response(cache_key, (reply_bytes, now + 300, True), now)
    else:
        # 6. Forward to upstream
        if not status:
            status = "Allowed (Forwarded)"

        active_provider = UPSTREAM_DNS_PROVIDER_CACHE
        if active_provider == "custom":
            if protocol == "UDP":
                reply_bytes = await forward_dns_udp(data)
            else:
                reply_bytes = await forward_dns_tcp(data)
        else:
            reply_bytes = await forward_dns_doh(data, provider_key=active_provider)

        if reply_bytes:
            try:
                reply_record = dnslib.DNSRecord.parse(reply_bytes)
                cname_blocked = False

                # 6b. CNAME Cloaking Inspection — unmask first-party subdomains aliasing to blocked trackers
                if CNAME_CLOAKING_ENABLED and not whitelisted and not is_blocking_disabled():
                    for rr in reply_record.rr:
                        if rr.rtype == dnslib.QTYPE.CNAME:
                            cname_target = str(rr.rdata.label).strip(".").lower()
                            if not cname_target:
                                continue
                            cname_chain = get_domains_to_check(cname_target)
                            cname_whitelisted = not allow_set.isdisjoint(cname_chain)
                            if not cname_whitelisted and allow_regex:
                                cname_whitelisted = any(p.search(cname_target) for p in allow_regex)
                            if cname_whitelisted:
                                continue

                            c_blocked, _, _ = _is_domain_blocked_for_group(group_id, cname_target, custom_rules)
                            if c_blocked:
                                logger.info(f"Blocked CNAME-cloaked tracker: {qname} -> {cname_target}")
                                reply_bytes = create_sinkhole_response(record, qname, qtype_str)
                                status = "Blocked (CNAME Cloak)"
                                _cache_dns_response(cache_key, (reply_bytes, now + 300, True), now)
                                cname_blocked = True
                                break

                if not cname_blocked:
                    ttl = get_min_ttl(reply_record)
                    _cache_dns_response(cache_key, (reply_bytes, now + ttl, False), now)
            except Exception:
                pass
        else:
            reply = record.reply()
            reply.header.rcode = dnslib.RCODE.SERVFAIL
            reply_bytes = reply.pack()
            status = "Failed (Upstream Timeout)"

    # Log query
    reply_time = (time.time() - start_time) * 1000.0
    log_query(client_ip, client_name, qname, qtype_str, status, group_name, reply_time)

    return reply_bytes

def log_query(client_ip: str, client_name: str, domain: str, query_type: str, status: str, group_name: str, reply_time_ms: float):
    """Enqueue log entry to be processed by background database writer, respecting privacy mode."""
    global PRIVACY_MODE
    if PRIVACY_MODE == 3:  # No Logging
        return
        
    logged_domain = domain
    logged_ip = client_ip
    logged_name = client_name
    
    if PRIVACY_MODE == 1:  # Stealth (Mask Domain)
        logged_domain = "[Hidden]"
    elif PRIVACY_MODE == 2:  # Anonymized (Mask Client IP & Name)
        logged_ip = "0.0.0.0"
        logged_name = "Anonymous Client"
        
    log_entry = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "client_ip": logged_ip,
        "client_name": logged_name,
        "domain": logged_domain,
        "query_type": query_type,
        "status": status,
        "group_name": group_name,
        "reply_time_ms": reply_time_ms
    }
    try:
        log_queue.put_nowait(log_entry)
    except asyncio.QueueFull:
        pass

def prune_query_logs():
    """Delete query logs older than the retention setting."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = 'log_retention_days'")
        row = cursor.fetchone()
        retention_days = int(row["value"]) if row else 7
        
        cursor.execute("DELETE FROM query_logs WHERE datetime(timestamp) < datetime('now', ?)", (f"-{retention_days} days",))
        deleted_count = cursor.rowcount
        conn.commit()
        if deleted_count > 0:
            logger.info(f"Pruned {deleted_count} old query logs (retention: {retention_days} days).")
            cursor.execute("PRAGMA incremental_vacuum;")
            conn.commit()
        conn.close()
    except Exception as e:
        logger.error(f"Error pruning query logs: {e}")

def flush_logs_sync(entries):
    """Synchronously insert query logs in a single transaction."""
    if not entries:
        return
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("BEGIN TRANSACTION")
        cursor.executemany("""
            INSERT INTO query_logs (timestamp, client_ip, client_name, domain, query_type, status, group_name, reply_time_ms)
            VALUES (:timestamp, :client_ip, :client_name, :domain, :query_type, :status, :group_name, :reply_time_ms)
        """, entries)
        conn.commit()
        logger.debug(f"Flushed {len(entries)} query logs to database in a single transaction.")
    except Exception as ex:
        logger.error(f"Failed to flush query logs: {ex}")
        try:
            conn.rollback()
        except Exception:
            pass
    finally:
        conn.close()

async def log_writer_worker():
    """Worker task that writes queued query logs into SQLite in timed chunks (every 30s or when count hits 50)."""
    logger.info("Starting optimized query log writer task.")
    accumulated = []
    last_flush_time = time.time()
    
    while True:
        try:
            # If we've hit 50 entries, flush immediately
            if len(accumulated) >= 50:
                await asyncio.get_running_loop().run_in_executor(None, flush_logs_sync, list(accumulated))
                accumulated.clear()
                last_flush_time = time.time()
                
            # Calculate remaining time until next scheduled 30s flush
            elapsed = time.time() - last_flush_time
            timeout = max(0.1, 30.0 - elapsed)
            
            try:
                # Wait for next item in queue
                entry = await asyncio.wait_for(log_queue.get(), timeout=timeout)
                accumulated.append(entry)
                log_queue.task_done()
            except asyncio.TimeoutError:
                # 30 seconds have passed since last flush, flush whatever we have accumulated
                if accumulated:
                    await asyncio.get_running_loop().run_in_executor(None, flush_logs_sync, list(accumulated))
                    accumulated.clear()
                last_flush_time = time.time()
                
        except asyncio.CancelledError:
            # Drain any remaining entries from the queue into accumulated before flushing
            while not log_queue.empty():
                try:
                    entry = log_queue.get_nowait()
                    accumulated.append(entry)
                    log_queue.task_done()
                except (asyncio.QueueEmpty, ValueError):
                    break
            # Flush remaining logs on cancellation (e.g. shutdown)
            if accumulated:
                try:
                    flush_logs_sync(accumulated)
                except Exception as e:
                    logger.error(f"Error flushing logs on shutdown: {e}")
            break
        except Exception as e:
            logger.error(f"Query log worker error: {e}")
            await asyncio.sleep(1)

async def dns_cache_cleaner():
    """Background task to remove expired records from the DNS cache and prune database logs."""
    logger.info("Starting DNS cache cleaner and log pruner task.")
    last_prune_time = 0.0
    while True:
        try:
            await asyncio.sleep(60)
            now = time.time()
            expired_keys = [k for k, v in DNS_CACHE.items() if now >= v[1]]
            for k in expired_keys:
                DNS_CACHE.pop(k, None)
            if expired_keys:
                logger.debug(f"Pruned {len(expired_keys)} expired DNS cache records.")
                
            # Run DB logs pruning every 12 hours
            if now - last_prune_time >= 43200:
                await asyncio.get_running_loop().run_in_executor(None, prune_query_logs)
                last_prune_time = now
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"DNS cache cleaner error: {e}")

class DNSUDPProtocol(asyncio.DatagramProtocol):
    """UDP protocol handler for the DNS server."""
    def connection_made(self, transport):
        self.transport = transport
        
    def datagram_received(self, data, addr):
        asyncio.create_task(self.handle_query(data, addr))
        
    async def handle_query(self, data, addr):
        reply = await resolve_dns(data, addr[0], "UDP")
        if reply and self.transport:
            try:
                self.transport.sendto(reply, addr)
            except Exception as e:
                logger.error(f"Failed sending UDP response to {addr}: {e}")

async def handle_dns_tcp(reader, writer):
    """TCP request handler for the DNS server with idle/read timeouts."""
    addr = writer.get_extra_info('peername')
    client_ip = addr[0] if addr else "unknown"
    try:
        while True:
            len_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=10.0)
            if not len_bytes:
                break
            length = int.from_bytes(len_bytes, byteorder='big')
            if length <= 0 or length > 4096:
                break
            data = await asyncio.wait_for(reader.readexactly(length), timeout=10.0)

            reply = await resolve_dns(data, client_ip, "TCP")
            if reply:
                resp_len = len(reply).to_bytes(2, byteorder='big')
                writer.write(resp_len + reply)
                await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.TimeoutError):
        pass
    except Exception as e:
        logger.error(f"TCP DNS server error for {client_ip}: {e}")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

async def start_dns_servers():
    """Start the UDP and TCP DNS servers on the configured port."""
    global BLOCK_REDIRECT_IP
    loop = asyncio.get_running_loop()

    # Refresh the block-redirect IP at server start (in case interface came up after module import)
    BLOCK_REDIRECT_IP = _detect_local_ip()
    logger.info(f"Block redirect IP set to: {BLOCK_REDIRECT_IP}")

    # Reload caches initially
    reload_clients_cache()
    reload_custom_rules_cache()
    reload_adlist_exceptions_cache()
    reload_upstream_dns_cache()
    reload_upstream_dns_provider_cache()
    reload_local_dns_cache()
    reload_privacy_mode()
    reload_dns_shield_settings()
    reload_blocking_pause_state()
    reload_premium_cache()
    reload_parental_rules_cache()
    
    # Start background helpers
    asyncio.create_task(log_writer_worker())
    asyncio.create_task(dns_cache_cleaner())
    
    # Start UDP Server
    logger.info(f"Starting UDP DNS server on {DNS_HOST}:{DNS_PORT}")
    try:
        udp_transport, udp_protocol = await loop.create_datagram_endpoint(
            lambda: DNSUDPProtocol(),
            local_addr=(DNS_HOST, DNS_PORT)
        )
    except Exception as e:
        logger.critical(f"Failed to start UDP DNS server on port {DNS_PORT}: {e}")
        raise e
        
    # Start TCP Server
    logger.info(f"Starting TCP DNS server on {DNS_HOST}:{DNS_PORT}")
    try:
        tcp_server = await asyncio.start_server(
            handle_dns_tcp,
            DNS_HOST,
            DNS_PORT
        )
    except Exception as e:
        logger.critical(f"Failed to start TCP DNS server on port {DNS_PORT}: {e}")
        udp_transport.close()
        raise e
        
    return udp_transport, tcp_server
