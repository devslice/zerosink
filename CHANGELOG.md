# Changelog

All notable changes to the ZeroSink project will be documented in this file.

## [1.3.11] - 2026-12-10

### Changed

- **🎨 Uniform Settings & Backup Card Layout (`static/index.html`)**:
  - Standardized all 12 Settings & Backup cards with consistent padding, `flex-col` stretching (`items-stretch`), uniform header bar heights, and bottom-aligned primary action buttons.
  - Expanded **Upstream DNS Provider** to full width (`lg:col-span-2`) so the 6-provider `3×2` grid has room to breathe and no longer leaves uneven row heights.
  - Paired related cards cleanly across the 2-column desktop grid (`System Statistics` + `Software Update`, `DNS Shield & Hardening` + `Privacy & Logs`, `Backup & Restore` + `Local DNS Records`, `User Account & Profile` + `Administrator Accounts`, `Change Password` + `Two-Factor Authentication (2FA)`).

## [1.3.10] - 2026-12-10

### Fixed

- **🧭 Tab & Subtab Persistence Across Browser Refresh (`static/index.html`)**:
  - Persisted `activeTab` via URL hash (`#dashboard`, `#logs`, `#groups`, `#parental`, `#settings`, `#guide`) and `localStorage` (`zerosink_active_tab`), plus `activeGroupSubTab` (`zerosink_group_subtab`), so refreshing the browser keeps you on the current page instead of resetting to the Dashboard.
  - Added `loadTabData()` and tab-aware initialization in `initApp()` so refreshing directly onto `Settings`, `Query Log`, or `Group Manager` immediately loads that tab's data (including `loadSettings()`).
- **🛠️ Settings Page Glitches & FOUC (`static/index.html`)**:
  - Fixed an Alpine.js `TypeError` on the Settings **Upstream DNS Provider** card where `provider.doh_url.replace('https://', '')` threw on the `custom` provider (`doh_url: null`).
  - Added `x-cloak` to the `dashboard`, `logs`, `groups`, and `settings` tab containers (matching `parental` and `guide`) to prevent brief multi-tab layout flashes during page load/refresh.

## [1.3.9] - 2026-12-10

### Added

- **📋 Expanded Curated Blocklist Catalogue (`backend/lists.py`)**:
  - Added **HaGeZi Multi PRO++** (`hagezi_pro_plus`) for aggressive blocking of stubborn mobile/news app ads, video ad networks, trackers, and telemetry.
  - Added **1Hosts (Lite)** (`onehosts_lite`) for balanced mobile-app, analytics, and news tracker blocking.
  - Added **GoodbyeAds (Mobile & In-App)** (`goodbyeads`) targeting iOS/Android in-app ads, video ad networks, and mobile tracking SDKs.
  - Added **EasyList (Firebog DNS)** (`easylist_dns`) providing core EasyList ad-server domains for DNS-level blocking.
  - Added **HaGeZi Samsung Native Telemetry** (`hagezi_samsung`), **HaGeZi LG webOS Telemetry** (`hagezi_lg`), and **HaGeZi Roku Native Telemetry** (`hagezi_roku`) to block native Smart TV and streaming device ads and ACR telemetry.

## [1.3.8] - 2026-12-10

### Added

- **👤 User Account & Administrator Management Panel**:
  - **Database Schema & Migration (`backend/database.py`)**: Added `email` and `created_at` columns to the `users` table with automatic migration for existing installations.
  - **Profile Update API (`POST /api/auth/profile`)**: Allows authenticated users to update their username and email address after confirming their current password, automatically issuing a fresh JWT so the session remains active without logging out.
  - **Multi-User Admin Endpoints (`GET/POST /api/users`, `DELETE /api/users/{id}`)**: List administrator accounts (excluding sensitive hashes/secrets), create new admin accounts (8+ character password policy), and delete secondary accounts with self-deletion and last-user protection.
  - **Dashboard UI (`static/index.html`)**: Added **User Account & Profile** and **Administrator Accounts** cards in Settings, and connected the sidebar profile badge to live user data (`username` & `email`) with quick navigation to Settings.
  - **Tests (`tests/test_adblock_security.py`)**: Added integration tests for `/api/auth/status`, `/api/auth/profile`, and `/api/users` CRUD and validation guards.

## [1.3.7] - 2026-12-10

### Added

- **🛡️ DNS Shield & Ad-Blocking Hardening**:
  - **CNAME Cloaking Unmasking**: Inspects upstream `CNAME` chains and sinkholes first-party subdomains that alias to known ad/tracking domains.
  - **Browser DoH Bypass Canary Blocking**: Responds with `NXDOMAIN` to `use-application-dns.net` and `_dns.resolver.arpa` (RFC 9462 DDR) so browsers respect local ZeroSink filtering.
  - **Network-Wide SafeSearch & Restricted YouTube**: Optional DNS VIP enforcement for Google, Bing, DuckDuckGo, and YouTube.
  - **DNS Shield UI Card & Cache Flush**: New Settings card (`GET/POST /api/settings/dns-shield`) and instant `POST /api/dns/flush-cache` button on both the Dashboard and Settings.
- **📋 Upgraded Blocklist Catalogue & Compiler (`backend/lists.py`)**:
  - Added 23 verified, live curated blocklists (HaGeZi Multi Light/Normal/Pro, HaGeZi Threat Intelligence Mini, HaGeZi Native Telemetry for Windows/Apple/Amazon, HaGeZi DoH/VPN Bypass, HaGeZi Fake/Scam, HaGeZi Pop-Up Ads, OISD Small/Big/NSFW, Perflyst Smart-TV, Dandelion Sprout Anti-Malware, URLhaus GitLab mirror, EasyPrivacy, Peter Lowe, Phishing Army, NoCoin, StevenBlack).
  - Auto-migrates dead/404/410 blocklist URLs (`urlhaus.abuse.ch`, `0xDarkMatter/aegis-blocklist`, `firebog/AdguardTelemetry`) to active replacements during DB initialization.
  - Added gzip streaming, strict domain validation, cosmetic/scriptlet/path/modifier filtering, AdGuard `@@||` upstream exception support (`compiled_exceptions`), `$badfilter` cancellation support, and per-adlist `domain_count`, `last_updated`, and `last_error` tracking.
- **⚡ Query Log & Dashboard Enhancements**:
  - Added 1-click **Allow / Block** quick-rule buttons directly on Query Log rows and Top Blocked / Top Allowed dashboard lists.
  - Added **Clear Logs** (`DELETE /api/logs`) and real-time compiled rule/list counters and cache hit rate KPIs on the Dashboard.
  - Added category filter pills (`All`, `Ads`, `Privacy`, `Security`, `Telemetry`, `Bypass`, `Family`) to the Blocklist Discovery panel.
  - Added WhatsApp to the Social Media category in Parental Controls UI and expanded wildcard CDN coverage across Social, Gaming, Entertainment, and Adult categories.
- **🧪 Expanded Unit Tests**: Added `tests/test_adblock_security.py` covering list parsing, SSRF URL validation, auth rate-limiting, 2FA temp token lifecycle, DoH canary, SafeSearch, CNAME cloaking, and bounded DNS cache eviction.

### Security

- **🔒 Authentication & Brute-Force Hardening (`backend/auth.py`, `backend/main.py`)**:
  - Added sliding-window rate limiting (`429 Too Many Requests`) on `/api/auth/login`, `/api/auth/verify-2fa`, and `/api/auth/complete-setup`.
  - Made `2fa_temp` JWTs single-use and attempt-bounded via `jti` tracking, and enforced a minimum 8-character password policy on setup and password changes.
  - Replaced `Math.random()` with `crypto.getRandomValues()` for client-side 2FA secret generation.
- **🔒 SSRF, TarSlip, & CORS Hardening**:
  - Added `validate_adlist_url()` to block `file://`, `localhost`, `.local`, loopback, and private/link-local IPs on adlist creation, group creation, backup import, and list streaming.
  - Added path-traversal and symlink/device-node checks (`TarSlip` protection) to `perform_system_update()`.
  - Restricted CORS `allow_origin_regex` to localhost and private LAN origins (`allow_credentials=False`) and added HTTP security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Content-Security-Policy`, and `Cache-Control: no-store` for `/api/*`).
  - Persisted `.jwt_secret` with `0o600` file permissions.
- **🔒 Subresource Integrity (SRI) & Modern Web Standards**:
  - Pinned third-party CDN scripts/styles (Alpine.js, Chart.js, QRious, MDI Icons) with `integrity="sha384-..."`, `crossorigin="anonymous"`, and `referrerpolicy="no-referrer"`.
  - Synchronized `<meta name="color-scheme">` with the theme toggle, modernized scrollbars with standard `scrollbar-color`/`scrollbar-width`, and upgraded the Setup Guide IP copy button with Invoker Commands (`command="--copy"`) and accessible live status feedback.

### Fixed

- **🐛 Smart Sinkhole vs. Blockpage Routing**: Adlist blocks now return an instant `0.0.0.0` / `::` sinkhole (and `NODATA` for `HTTPS`/`SVCB` queries per RFC 9460) instead of redirecting every ad request to the Pi's web server, while Custom Blacklist and Downtime Schedule blocks continue to serve the themed blockpage.
- **🐛 Bounded DNS Cache & Log Queue**: Capped `DNS_CACHE` at 10,000 entries and `log_queue` at 5,000 entries with TCP DNS read timeouts to prevent memory exhaustion on Raspberry Pi Zero 2 W.
- **🐛 Missing `sqlite3` Import & Logout State Crash**: Added missing `import sqlite3` in `backend/main.py`, fixed `logout()` setting `stats = null` (which could throw on dashboard bindings), and fixed `confirmModal` closing before executing `onConfirm`.
- **🐛 Service Worker Caching**: Updated `/sw.js` (`zerosink-v2`) to use network-first for the app shell and bypass `/api/*` requests.

## [1.3.6] - 2026-07-06

### Added

- **🧪 Unit Tests for JWT Secret Loading**: Added a comprehensive test suite for `_load_or_create_jwt_secret` in `tests/test_config.py` using `pytest` and `unittest.mock` to verify environment fallback, file reading, empty file generation, and non-existent file handling.
- **🔒 Git Ignore update**: Updated `.gitignore` to ignore the dynamically generated local JWT secret file `data/.jwt_secret`.

## [1.3.5] - 2026-07-03

### Added

- **🖥️ Full-screen Upgrading Overlay**: Integrated a premium full-screen upgrade overlay in `static/index.html`. When an automated update is triggered, a modal with a loading spinner, status indicator, and dynamic progress bar is displayed across the screen to clearly show that the system is installing dependencies and restarting. This prevents the dashboard from appearing hung or broken to the user during the process.

## [1.3.4] - 2026-07-03

### Fixed

- **🔒 Reset Parental Controls State on Logout**: Fixed an issue where the parental controls state (`parentalGroups`, `parentalAppBlocks`, `selectedParentalGroupId`, and `downtimeSchedules`) was not cleared in the frontend during user logout or when a session expired. As a result, the old state remained active in browser memory. During transitions (such as rendering the login panel), rendering-related events triggered programmatic checkbox check modifications that fired the `toggleAppBlock` API handler without credentials, displaying a "Failed updating app block: Not authenticated" error toast.

## [1.3.3] - 2026-07-03

### Fixed

- **🔄 Robust System Update Reconnect**: Refactored the update installer reconnect logic in `static/index.html`. The previous implementation had a fixed 6-second timeout before starting to poll the backend. On slower devices (e.g. Raspberry Pi Zero 2 W) or slow network connections, the update download took longer than 6 seconds, causing the UI to think the server was online, reload, and then crash when the server finally shut down to apply the update. The polling loop now dynamically waits for the server to go offline first before verifying it is back online.

## [1.3.2] - 2026-07-03

### Security

- **🔒 Fix insecure TLS context**: Replaced all uses of `ssl._create_unverified_context()` with `ssl.create_default_context()` in `backend/main.py`. This affects the system update downloader, auto-update checker, Stripe subscription verification, checkout session creation, and premium session resolver. The previous configuration bypassed TLS certificate validation entirely, leaving these requests vulnerable to man-in-the-middle (MitM) attacks.
- **🔒 Fix SQL injection in list compilation**: Added strict integer validation for `group_id` at the entry point of `compile_group_lists` in `backend/lists.py`, ensuring the value is always cast to `int` before use in any SQLite query.

### Performance

- **⚡ Optimise DNS domain pattern matching (O(N·M) → O(1))**: Pre-compiles all `APP_CATEGORIES` patterns into `COMPILED_EXACT` sets and `COMPILED_SUFFIX` tuples at module import time. `is_domain_in_category` now does set membership tests and `str.endswith(tuple)` calls instead of nested Python loops, dramatically reducing per-query latency for parental-control checks.
- **⚡ Optimise custom rule matching**: Replaces per-domain `for` loops in the whitelist/blacklist check inside `resolve_dns` with `set.isdisjoint()` and `any()` generators, reducing unnecessary iterations on every DNS resolution.
- **⚡ Non-blocking dashboard file read**: Wraps the `index.html` file read in `asyncio.to_thread()` so it no longer blocks the FastAPI event loop during dashboard page loads under concurrent requests.

### Changed

- **🧹 Remove unused `sys` import**: Removed a dead `import sys` inside `perform_system_update` in `backend/main.py`.

## [1.3.1] - 2026-06-30

### Changed

- **Reworded backup/restore description in Settings**: Replaced the technical "streamable JSON backup" / "atomically" wording with plain English — "Download your full configuration… as a JSON file. You can restore it later to replace everything in one go."

## [1.3.0] - 2026-06-30

### Added

- **Themed confirmation modal**: Replaced all native `confirm()` dialogs with a custom modal styled to match the app's light/dark theme. The modal features a contextual icon (alert circle for dangerous actions, help circle for neutral), a lime-green confirm button for safe actions, and a red confirm button for destructive actions (delete, deactivate, restore). Covers Upgrade ZeroSink, Delete Group, Release DHCP Lease, Restore Configuration, Deactivate Premium, and Delete Downtime Schedule.

## [1.2.2] - 2026-06-30

### Changed

- **Removed `https://` prefix from DoH URLs in provider cards**: Stripped the protocol prefix from displayed URLs so only the host and path are shown (e.g. `1.1.1.1/dns-query`). The full URL remains available via hover tooltip.

## [1.2.1] - 2026-06-30

### Changed

- **Reduced DoH URL font size in provider cards**: Changed the upstream DNS provider card URL text from `text-2xs` to `text-[10px]` with tighter line-height so full HTTPS URLs fit within the card without overflow. Added a hover tooltip showing the complete URL.

## [1.2.0] - 2026-06-30

### Changed

- **Upstream DNS Provider padlock badges**: Replaced the "Encrypted"/"Unencrypted" text labels in each provider card with a coloured padlock icon — green (`#32cd32`) closed lock for encrypted (DoH) providers, red open lock for unencrypted (Custom IPs). Added an inline legend in the section description to clarify the icon meanings.

## [1.1.0] - 2026-06-30

### Added

- **DNS-over-HTTPS (DoH) Upstream Forwarding**: ZeroSink now forwards all allowed DNS queries to the upstream resolver over **encrypted HTTPS (port 443)** rather than plain UDP/TCP port 53. This means your ISP can no longer inspect or log your DNS queries. Implemented using `httpx` with HTTP/2 support and the RFC 8484 `application/dns-message` wire format via HTTPS POST.

- **Upstream DNS Provider Picker**: Replaced the raw IP textarea in Settings with a visual provider card picker offering 5 pre-configured DoH providers:
  - **Cloudflare (1.1.1.1)** — Fast, privacy-first, GDPR compliant, no logging.
  - **Google (8.8.8.8)** — Highly reliable with global infrastructure.
  - **Quad9 (9.9.9.9)** — Privacy-focused with malware/threat blocking. Non-profit operated.
  - **NextDNS** — Configurable cloud DNS with analytics.
  - **AdGuard DNS** — Ad and tracker blocking at the DNS level.
  - **Custom IPs** — Falls back to plain UDP/TCP for manually-specified IP addresses; clearly labelled as unencrypted.
  - Each card displays an encrypted 🔒 / unencrypted ⚠️ badge so users understand the privacy tradeoff at a glance.

- **Transparent UDP Fallback**: If a DoH request fails (e.g. temporary network issue), ZeroSink silently retries using the provider's known IP over plain UDP to ensure DNS resolution never breaks.

- **New API endpoint** `GET /api/settings/dns-providers` — returns the full provider catalogue as JSON so the frontend is fully data-driven and new providers can be added without UI changes.

- **`upstream_dns_provider` settings key**: Persisted to the database alongside the existing `upstream_dns` custom IP field. Hot-reloaded into the DNS engine without a restart when changed via Settings.

## [1.0.9] - 2026-06-30


### Fixed

- **In-App Auto-Update Version Display Bug**: The `FRONTEND_VERSION` constant in `static/index.html` was stuck at `1.0.8` while `backend/config.py` had already been incremented to `1.0.9`. After an in-app update completed and the backend restarted, the `checkForUpdates()` logic detected this mismatch, cleared browser caches, and reloaded — but since the deployed HTML still had the old constant baked in, users continued to see the stale version number after refreshing. Fixed by syncing `FRONTEND_VERSION` to `1.0.9`.

### Added

- **In-App PWA Installation Modal**: Replaced reliance on the default mobile browser install banner with a custom lime-green themed modal built directly into the dashboard UI. The native `beforeinstallprompt` event is intercepted, its default behaviour prevented, and the event instance saved to Alpine.js state. A polished slide-down modal with an "Install ZeroSink App" button then presents itself after a short load delay. Clicking it triggers the native `.prompt()` handler; pressing "Not now" suppresses future prompts for the session via `localStorage`. The modal automatically hides once the PWA is successfully installed via the `appinstalled` event.

- **Context-Specific Web Block Pages**: Replaced blank browser "Cannot Reach" errors with informative, themed block pages served directly by ZeroSink's web server. The DNS engine now resolves blocked A/AAAA queries to the Pi's own LAN IP (`BLOCK_REDIRECT_IP`) instead of `0.0.0.0`, causing blocked HTTP/HTTPS traffic to land on the ZeroSink web server. The `/` route inspects the `Host` header: if the host is not a recognised dashboard hostname (e.g. `zerosink.local` or a bare IP), a dedicated dark-mode, lime-green branded `_build_blockpage()` HTML page is returned. The blockpage displays context-specific messaging:
  - Custom block rules: *"Access Denied: This Domain is Blocked"* with a red badge.
  - Downtime schedules: *"Browsing Paused: ZeroSink Downtime Schedule is Active"* with an amber badge.
  - Non-web infrastructure queries (MX, TXT, SRV, AAAA-only) continue to receive standard `0.0.0.0` sinkhole responses, preventing browser spinners from hanging.
  - Block-redirect responses use a 10-second TTL so that unblocking rules take effect immediately on the next DNS lookup.

- **Immediate DNS Cache Flush on CRUD**: Added a `flush_dns_cache()` function to `backend/dns_engine.py` that atomically clears the entire in-memory TTL DNS cache. This function is now called immediately after every CRUD operation on custom block rules, downtime schedules, and app-block toggles, ensuring the next incoming DNS packet evaluates the live database state with zero delay.

- **Deep App Bypass Hardening — Expanded Wildcard CDN Coverage**: Upgraded all entries in `APP_CATEGORIES` from plain-domain string matching to a full wildcard-aware pattern system (patterns prefixed with `*.` match any subdomain). Specific additions:
  - **WhatsApp** (new `social` sub-category): `*.whatsapp.net`, `*.whatsapp.com`, `*.fbcdn.net` — closes all Meta CDN fallback paths.
  - **Discord**: Added `*.discord.gg`, `*.discord.media`, `*.discordapp.net` to the existing gaming block.
  - **Netflix**: Added `*.nflximg.net` alongside existing `*.nflxvideo.net`, `*.nflxext.com`, `*.nflxso.net`.
  - **Disney+**: Added `*.disney-plus.net` and `*.media.dssott.com` to the existing Disney block.
  - **Epic Games / Fortnite**: Added `*.akamaized.net` to close Akamai CDN fallback for Fortnite content delivery.
  - All social, streaming, and gaming categories now include wildcard variants of their base domains, preventing cached-IP or direct-CDN bypass.
  - Added `ENGINE_NATIVE_DENY` list stub for future engine-level unconditional deny rules (currently documents WhatsApp/Meta infrastructure intent).
  - Added deployment note recommending a `conntrack` flush script on the system firewall when a device group transitions from Allowed to Blocked to break active TCP/UDP states.

### Changed

- **`ZEROSINK_WEB_PORT`** remains defaulted to port `80` with no external proxy or cloud routing reintroduced.
- `is_domain_in_category()` refactored to use a new `_domain_matches_pattern()` helper that correctly handles both bare-domain and `*.`-wildcard pattern entries in a single code path.
- `start_dns_servers()` now refreshes `BLOCK_REDIRECT_IP` at startup by re-running the local IP detection routine, ensuring the correct LAN interface IP is captured even if the network interface came up after Python module import.

### Fixed

- **Dashboard Content Clipping**: Fixed the main dashboard layout wrapper using `min-h-screen` which allowed the page to grow taller than the viewport, cutting off the bottom of the content. Changed the wrapper to `h-screen overflow-hidden` so the sidebar and main content area are always constrained to the viewport height. The main scroll area (`overflow-y-auto`) now handles all scrolling within the bounded flex container, ensuring all dashboard content is always reachable. Also removed the redundant `max-h-screen` from the `<main>` element since the parent now enforces the boundary correctly.

- **Session Lost After Updates/Restarts — JWT Secret Persistence**: Previously `JWT_SECRET` was generated with `secrets.token_hex(32)` on every process start, which meant all active JWT sessions were invalidated every time the service restarted (e.g. after an automatic update). Added `_load_or_create_jwt_secret()` in `backend/config.py` which saves a randomly generated secret to `data/.jwt_secret` on first boot and loads the same key on every subsequent start. Users will now stay logged in across updates and service restarts. The `ZEROSINK_JWT_SECRET` environment variable still takes priority for containerised deployments.

## [1.0.8] - 2026-06-29

### Changed
- **Subscribe Now reverted to Payment Link**: Reverted the Subscribe Now button back to a simple Stripe Payment Link. Since the Payment Link is already configured in the Stripe Dashboard to redirect to `http://zerosink.local/?session_id={CHECKOUT_SESSION_ID}`, no dynamic session creation or Stripe secret key on the Pi is required. The dynamic `/api/premium/create-checkout-session` endpoint remains available as an alternative.

## [1.0.7] - 2026-06-29

### Fixed
- **Python Scoping Bug**: Fixed `UnboundLocalError: cannot access local variable 'urllib'` in `verify_stripe_subscription` caused by importing `urllib.error` after the variable was already referenced. All imports moved to the top of the function using aliased names.
- **Stripe Redirect to Login Fix**: Replaced the static Stripe Payment Link with a dynamic Checkout Session created via the Stripe API. The backend now generates a real session with `success_url=http://zerosink.local/?session_id={CHECKOUT_SESSION_ID}`, ensuring Stripe redirects users back to the dashboard (not to login) with the session ID embedded for automatic activation.

## [1.0.6] - 2026-06-29

### Fixed
- **Cloudflare WAF Block Fix**: Added a standard browser User-Agent header and unverified SSL context to the Stripe subscription verification requests in the backend, resolving `403 Forbidden` errors triggered by Cloudflare's bot-detection (Error 1010) on default `urllib` signatures.

## [1.0.5] - 2026-06-29

### Added
- **Manual Update Check Button**: Added a "Check for Updates" button to the Software Update settings card, allowing users to manually force a GitHub update verification request at any time and get real-time toast feedback.

## [1.0.4] - 2026-06-29

### Added
- **Automatic License Activation**: Implemented automatic resolution and activation of premium licenses via Stripe Checkout Session IDs (`cs_...`). When redirected back to the dashboard, the app automatically verifies the checkout session, extracts the subscription ID, saves the license, and unlocks premium features instantly without manual copy-pasting.

## [1.0.3] - 2026-06-29

### Added
- **Fully Automatic Updates**: Added a background daemon thread that queries GitHub for new releases every 24 hours and automatically installs updates (pulling files, running pip dependencies, and running DB migrations) before restarting.
- **PWA Auto-Cache Buster**: Integrated version checking in the frontend UI. If the browser holds a cached PWA version of `index.html` that mismatches the running backend version, it automatically unregisters service workers, purges caches, and reloads the page to keep the client interface synchronized with the backend.

## [1.0.2] - 2026-06-29

### Changed
- **Stripe Checkout Link & JS Bug Fix**: Resolved a frontend runtime ReferenceError by correctly declaring `premiumCheckoutUrl` in the AlpineJS state variables, updating status loaders, and adding a static HTML fallback `href` for the Subscribe button to guarantee reliable checkout transitions.

## [1.0.1] - 2026-06-28

### Changed
- **Premium Card Layout Adjustment**: Increased the maximum width and adjusted the column proportions (60/40 split) of the Premium Add-on promotion card to prevent the Stripe Subscription ID text input field from being squashed.

## [1.0.0] - 2026-06-28

### Added
- Initial launch of ZeroSink, featuring:
  - Local DNS blocking and query logging.
  - Multi-user authentication with Two-Factor Authentication (2FA) support.
  - Premium Parental Controls (downtime schedules and app category blocking).
  - Secure Stripe-based subscription verification proxy via Cloudflare Workers.
