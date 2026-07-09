# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed
- `backend/src/automation/cloudflare_signup.py`: `camoufox.exceptions.InvalidProxy` crash at `with browser_ctx as browser:` — Camoufox runs `public_ip()` through the proxy lazily at `__enter__` (when `geoip=True`), which the old constructor-time try/except could not catch. Added a module-level `@contextmanager _browser_with_fallback` that catches proxy failures at `__enter__` and falls back to a direct (no-proxy) launch. `geoip=True` is preserved for working proxies.
- `backend/src/automation/cloudflare_signup.py`: `Page.goto: NS_ERROR_CONNECTION_REFUSED` crash on the signup page navigation. Replaced the single blind retry with a 3-attempt loop (mirrors the existing login-goto idiom) that also matches `NS_ERROR_CONNECTION_REFUSED` / `net::ERR_CONNECTION_REFUSED`, retries with `wait_for_load_state` + small sleep, and raises a clear `RuntimeError` on exhaustion instead of proceeding with a broken page.

### Changed
- `backend/src/routes/automation/codebuddy/route.ts` (`validateProxy`): now performs a real proxied HTTP GET to `https://api.ipify.org` and accepts only a 200 response with an IP-shaped body, within the configured timeout. SOCKS proxies (socks4/socks5) use the `socks-proxy-agent` package (`SocksProxyAgent`) — previously SOCKS was port-open only. HTTP/HTTPS proxies keep the manual CONNECT+TLS tunnel but now issue a real GET and verify the body. Signature unchanged.

### Notes
- Geoip trade-off: `geoip=True` is kept so geolocation matches the proxy IP for working proxies (suppresses LeakWarning). Direct fallback is used only when a proxy is detected as dead at browser `__enter__`, so dead proxies no longer crash the run.
