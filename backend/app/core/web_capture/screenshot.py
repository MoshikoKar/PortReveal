"""Passive Playwright screenshots (soft-fail if Chromium is missing)."""
from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from io import BytesIO
from urllib.parse import urljoin, urlsplit

from .classify import BLANK_PAGE_REASON, auth_challenge_scheme, unusable_page_reason
from .target import DevicePin, build_url, host_of, url_host

log = logging.getLogger(__name__)

VIEWPORT = {"width": 1280, "height": 720}
# A page must stay put (no main-frame navigation) this long before it is captured, so a JS
# redirect that fires shortly after load is followed instead of photographing the stub page.
QUIET_MS = 1200
OFF_DEVICE_ERROR = "redirect outside target"
# Host names safe to hand to Chromium's --host-resolver-rules (inventory names are not validated).
_RULE_NAME_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.-]{0,252})$")
NETWORK_IDLE_MS = 4000
META_REFRESH_RE = re.compile(r"^\s*\d*(?:\.\d+)?\s*[;,]?\s*(?:url\s*=\s*)?['\"]?([^'\"]*)", re.I)

# Does the page show anything? Text (incl. shadow DOM), sized media/controls/frames, or a CSS
# background image. Also returns any <meta http-equiv=refresh> so it can be followed at once,
# plus title/body text for soft-error / default-page checks after JS has run (SPA "Not Found").
_MEASURE_JS = """
() => {
  const MEDIA = 'img,svg,canvas,video,object,embed,iframe,frame,input,select,textarea,button';
  const sized = (el, min) => { const r = el.getBoundingClientRect(); return r.width >= min && r.height >= min; };
  const meta = document.querySelector('meta[http-equiv="refresh" i]');
  const refresh = meta ? meta.getAttribute('content') : null;
  const title = (document.title || '').trim().slice(0, 500);
  const text = ((document.body && document.body.innerText) || '').replace(/\\s+/g, ' ').trim().slice(0, 2000);
  const body = document.body;
  if (body && (body.innerText || '').trim()) return { visible: true, refresh, title, text };
  let visible = false;
  const walk = (root) => {
    for (const el of root.querySelectorAll('*')) {
      if (visible) return;
      if (el.shadowRoot) {
        if ((el.shadowRoot.textContent || '').trim()) { visible = true; return; }
        walk(el.shadowRoot);
      }
      if (el.matches(MEDIA) && sized(el, 16)) visible = true;
    }
  };
  walk(document);
  if (!visible) {
    const els = [document.documentElement, ...document.querySelectorAll('*')].slice(0, 500);
    visible = els.some((el) => (getComputedStyle(el).backgroundImage || '').includes('url(') && sized(el, 64));
  }
  return { visible, refresh, title, text };
}
"""


@dataclass
class ScreenshotResult:
    status: str  # captured | skipped | failed
    data: bytes | None = None
    error: str | None = None
    title: str | None = None
    body_text: str | None = None
    final_url: str | None = None  # where the browser ended up (e.g. an internal SSO login)
    # HTTP auth challenge seen while loading (page itself, or the API calls of a single-page app
    # such as WildFly's HAL console, which loads with 200 and then gets 401 from /management).
    auth_scheme: str | None = None
    # A main-frame navigation to another server that was blocked (the page leaves the device).
    left_device: str | None = None
    # Hosts of other servers the page tried to load from (scripts, images, frames, API calls): every
    # such request is aborted, never sent. Recorded as "out of scope" information.
    blocked: list[str] = field(default_factory=list)


def playwright_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401

        return True
    except Exception:
        return False


def _to_webp(png_bytes: bytes) -> bytes:
    try:
        from PIL import Image

        img = Image.open(BytesIO(png_bytes))
        out = BytesIO()
        img.save(out, format="WEBP", quality=70, method=4)
        return out.getvalue()
    except Exception:
        return png_bytes


def meta_refresh_target(content: str | None, base_url: str) -> str | None:
    """Absolute URL of a ``<meta http-equiv=refresh content="5; url=...">``, or None."""
    if not content:
        return None
    m = META_REFRESH_RE.match(content)
    target = m.group(1).strip() if m else ""
    return urljoin(base_url, target) if target else None


_NET_ERRORS = {
    "ERR_CONNECTION_REFUSED": "connection refused",
    "ERR_CONNECTION_TIMED_OUT": "timed out",
    "ERR_TIMED_OUT": "timed out",
    "ERR_NAME_NOT_RESOLVED": "DNS name not found",
    "ERR_CONNECTION_RESET": "connection reset",
    "ERR_ADDRESS_UNREACHABLE": "address unreachable",
    "ERR_ABORTED": "blocked: outside the scanned networks",
    "ERR_SSL_PROTOCOL_ERROR": "TLS error",
}


def _load_error(start_url: str, nav_failure: list[str]) -> str:
    """Why the browser ended on its error page, naming the URL that failed when it is not the start."""
    if not nav_failure:
        return "browser could not load the page"
    failed_url, failure = nav_failure
    code = failure.replace("net::", "").strip()
    reason = _NET_ERRORS.get(code, code.lower().replace("err_", "").replace("_", " ") or "failed")
    try:
        u = urlsplit(failed_url)
        start = urlsplit(start_url)
        where = u.netloc if (u.hostname, u.port) != (start.hostname, start.port) else None
    except ValueError:
        where = None
    return f"redirect to {where} failed ({reason})" if where else f"page failed to load ({reason})"


def _settle(page, navs: list[int], budget_ms: int, cancel_check: Callable[[], bool] | None) -> dict:
    """Wait until the page shows content and stopped navigating; return the last measure state.

    Handles slow single-page apps and "loading…" stubs that redirect after a second or two:
    each main-frame navigation restarts the quiet window, a meta refresh is followed at once,
    and a still-blank page keeps waiting until ``budget_ms`` runs out.
    """
    end = time.monotonic() + max(0, budget_ms) / 1000
    followed: set[str] = set()
    last: dict = {"visible": False, "refresh": None, "title": None, "text": None}
    while True:
        if cancel_check and cancel_check():
            return last
        left = int((end - time.monotonic()) * 1000)
        try:
            page.wait_for_load_state("networkidle", timeout=max(1, min(left, NETWORK_IDLE_MS)))
        except Exception as exc:
            # Normal for chatty pages (polling, websockets): settling goes on with the quiet window.
            log.debug("settle %s: network never idle (%s)", page.url[:120], type(exc).__name__)
        before = navs[0]
        page.wait_for_timeout(max(0, min(QUIET_MS, int((end - time.monotonic()) * 1000))))
        try:
            state = page.evaluate(_MEASURE_JS)
        except Exception:
            state = None  # execution context destroyed: a navigation is in flight
        out_of_time = time.monotonic() >= end
        if navs[0] != before or state is None:
            if out_of_time:
                return last
            continue  # a late redirect started: wait for the page it lands on
        last = state
        visible = bool(state.get("visible"))
        target = meta_refresh_target(state.get("refresh"), page.url)
        if target and target not in followed and target.rstrip("/") != page.url.rstrip("/") and not out_of_time:
            followed.add(target)
            try:
                page.goto(target, wait_until="domcontentloaded", timeout=max(1000, left))
            except Exception as exc:
                # The shot is still taken of whatever loaded; take_screenshot reports real failures.
                log.debug("settle %s: meta refresh to %s failed (%s)", page.url[:120], target[:120],
                          type(exc).__name__)
            continue
        if visible or out_of_time:
            return last
        page.wait_for_timeout(300)  # still blank: give a late render / redirect more time


# A screenshot whose pixels barely vary (all white / one colour) shows nothing, whatever the DOM says
# (sized but empty <img>/<input>/<button>, a CSS background that never loaded).
BLANK_STDDEV = 2.0


def is_blank_image(png_bytes: bytes) -> bool:
    """True when the image is (nearly) one uniform colour. Unreadable images are not judged blank."""
    try:
        from PIL import Image, ImageStat

        img = Image.open(BytesIO(png_bytes)).convert("L")
        return ImageStat.Stat(img).stddev[0] < BLANK_STDDEV
    except Exception:
        return False


def make_route_handler(pin: DevicePin, main_frame, left: list[str], blocked: list[str]):
    """Playwright route handler: only the device itself is ever contacted.

    A request to the device IP or one of its own names goes to the device IP (a name travels only
    as Host header / SNI). Any other request - main-frame navigation or subresource (script, image,
    frame, XHR) - is aborted and recorded: a page on the device can never load or run content from
    another server, internal or external. Navigations away are also listed in ``left``.
    """

    def handler(route):
        req = route.request
        if not pin.owns(req.url):
            if req.is_navigation_request() and req.frame == main_frame:
                left.append(req.url)
            elif not req.url.startswith(("data:", "blob:", "about:")):
                host = host_of(req.url) or req.url.split(":", 1)[0]
                if host not in blocked:
                    blocked.append(host)
            return route.abort()
        nav = req.is_navigation_request() and req.frame == main_frame
        send_url, name = pin.connect(req.url)
        if name:
            headers = {**req.headers, "host": pin.host_header(req.url) or name}
            try:
                return route.fulfill(response=route.fetch(url=send_url, headers=headers, max_redirects=0))
            except Exception:
                return route.abort()  # never let Chromium retry the name by DNS
        if req.url.startswith("https:"):
            try:
                return route.fulfill(response=route.fetch(max_redirects=0 if nav else 20))
            except Exception:
                pass
        return route.continue_()  # the URL already names the device IP

    return handler


def resolver_rules(pin: DevicePin) -> str | None:
    """Chromium ``--host-resolver-rules`` mapping each of the device's names to its IP, so even
    connections the route handler never sees (WebSockets) cannot follow DNS to another server."""
    names = [n for n in pin.names if _RULE_NAME_RE.match(n)]
    return ", ".join(f"MAP {n} {url_host(pin.ip)}" for n in names) or None


def take_screenshot(
    url: str,
    *,
    pin: DevicePin,
    timeout_ms: int,
    vhost: str | None = None,
    settle_ms: int = 8000,
    cancel_check: Callable[[], bool] | None = None,
) -> ScreenshotResult:
    """Load URL passively and capture a viewport image. Soft-fails if browser missing.

    The browser only ever connects to ``pin.ip``. With ``vhost`` (one of the device's names) the
    page is opened under that name, so virtual-host routing, cookies and relative links work, but
    each request to it is sent to the device IP with that name as Host header. A navigation to
    any other server is blocked and reported as ``left_device``; ``final_url`` uses the IP.

    After the first load the page gets up to ``settle_ms`` to finish rendering and to follow
    late (JS / meta refresh) redirects. A page that still shows nothing is skipped as blank.
    Soft-error / default server pages that only become obvious after JS (e.g. SPA "Not Found")
    are skipped with the classification reason instead of becoming a usable screenshot.
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return ScreenshotResult(status="skipped", error="Chromium unavailable")

    if cancel_check and cancel_check():
        return ScreenshotResult(status="skipped", error="cancelled")

    start_url = url
    if vhost:
        u = urlsplit(url)
        start_url = build_url(u.scheme, vhost, u.port or (443 if u.scheme == "https" else 80),
                              u.path + (f"?{u.query}" if u.query else ""))
    args = ["--disable-gpu", "--no-sandbox"]
    rules = resolver_rules(pin)
    if rules:
        args.append(f"--host-resolver-rules={rules}")

    try:
        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True, args=args)
            except Exception:
                return ScreenshotResult(status="skipped", error="Chromium unavailable")
            try:
                context = browser.new_context(
                    viewport=VIEWPORT,
                    ignore_https_errors=True,
                    accept_downloads=False,
                )
                page = context.new_page()
                page.set_default_timeout(timeout_ms)

                # Every HTTPS request to the device is proxied through the API client (which
                # honours ignore_https_errors) instead of letting Chromium's TLS stack reject internal
                # IIS/appliance certs outright (e.g. ERR_SSL_KEY_USAGE_INCOMPATIBLE). Redirects are
                # issued back to the browser, so the device guard applies to every hop. Requests to
                # any other server are aborted (see make_route_handler).
                left: list[str] = []
                blocked: list[str] = []
                _route_handler = make_route_handler(pin, page.main_frame, left, blocked)

                navs = [0]
                auth: list[str] = []

                def _on_nav(frame):
                    if frame == page.main_frame:
                        navs[0] += 1

                def _on_response(resp):
                    if auth:
                        return
                    try:
                        scheme = auth_challenge_scheme(resp.status, resp.headers)
                        if scheme and pin.owns(resp.url):
                            auth.append(scheme)
                    except Exception:
                        pass

                nav_failure: list[str] = []

                def _on_request_failed(req):
                    try:
                        if req.is_navigation_request() and req.frame == page.main_frame:
                            nav_failure[:] = [req.url, req.failure or ""]
                    except Exception:
                        pass

                page.route("**/*", _route_handler)
                page.on("framenavigated", _on_nav)
                page.on("requestfailed", _on_request_failed)
                page.on("response", _on_response)
                try:
                    page.goto(start_url, wait_until="domcontentloaded", timeout=timeout_ms)
                except Exception:
                    pass
                state = _settle(page, navs, settle_ms, cancel_check)
                if cancel_check and cancel_check():
                    return ScreenshotResult(status="skipped", error="cancelled")
                if left:
                    # The page sends the browser to another server: that page is not this device.
                    return ScreenshotResult(status="skipped", error=OFF_DEVICE_ERROR, left_device=left[0],
                                            blocked=blocked)
                current = page.url or ""
                if current.startswith("chrome-error:"):
                    return ScreenshotResult(status="failed", error=_load_error(start_url, nav_failure))
                try:
                    if current and current != "about:blank" and not pin.owns(current):
                        return ScreenshotResult(status="failed", error=OFF_DEVICE_ERROR)
                except Exception:
                    pass
                if current and pin.owns(current):
                    current = pin.connect(current)[0]  # stored URLs name the device IP
                title = (state.get("title") or None) or None
                body_text = (state.get("text") or None) or None
                auth_scheme = auth[0] if auth else None
                if not state.get("visible"):
                    return ScreenshotResult(
                        status="skipped", error=BLANK_PAGE_REASON, title=title, body_text=body_text,
                        auth_scheme=auth_scheme, final_url=current or None, blocked=blocked,
                    )
                # Probe-time HTML can look like a real SPA shell; after JS the page may only be
                # "Not Found" or a stock Tomcat/IIS welcome - treat those as unusable. A page
                # behind an auth challenge is a login, whatever its "401 Unauthorized" text says.
                reason = None if auth_scheme else unusable_page_reason(200, title, body_text=body_text)
                if reason:
                    return ScreenshotResult(
                        status="skipped", error=reason, title=title, body_text=body_text, blocked=blocked,
                    )
                png = page.screenshot(type="png", full_page=False)
                if is_blank_image(png):
                    return ScreenshotResult(
                        status="skipped", error=BLANK_PAGE_REASON, title=title, body_text=body_text,
                        auth_scheme=auth_scheme, final_url=current or None, blocked=blocked,
                    )
                return ScreenshotResult(
                    status="captured", data=_to_webp(png), title=title, body_text=body_text,
                    auth_scheme=auth_scheme, final_url=current or None, blocked=blocked,
                )
            finally:
                browser.close()
    except Exception as exc:
        log.warning("screenshot error for %s: %s", url[:120], exc)
        return ScreenshotResult(status="failed", error="screenshot failed")
