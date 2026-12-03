"""Execute one Web Capture job: inventory → probe → classify → screenshot."""
from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import get_settings
from ...db import session_scope, utcnow
from ...models import (
    INTERNAL_ERROR,
    SCREENSHOT_CAPTURED,
    SCREENSHOT_FAILED,
    SCREENSHOT_NOT_REQUESTED,
    SCREENSHOT_SKIPPED,
    WEB_CAPTURE_CANCELLED,
    WEB_CAPTURE_COMPLETED,
    WEB_CAPTURE_FAILED,
    WEB_CAPTURE_PARTIAL,
    WEB_CAPTURE_QUEUED,
    WEB_CAPTURE_RUNNING,
    WEB_PAGE_HOME,
    WEB_PAGE_LOGIN,
    WEB_PAGE_STREAM,
    DevicePort,
    Exclusion,
    WebCapture,
    WebPage,
    new_uuid,
)
from ...netutils import AddressSet, TargetError, ip_sort_key
from ...scanner import scanner_status
from ...settings_store import WebCaptureSettings, get_section
from ..image_intel import average_hash, ocr_text
from ..scope import OUT_OF_SCOPE, Scope, load_scope, parse_ip_targets
from ..web_storage import delete_capture_files, write_screenshot
from .classify import (
    BLANK_PAGE_REASON,
    UNAVAILABLE_PREFIX,
    looks_like_login_html,
    looks_like_login_url,
    unusable_page_reason,
)
from .inventory import find_web_endpoints
from .mock import mock_probe_endpoint, mock_rtsp_endpoint, placeholder_image
from .probe import EndpointProbe, probe_endpoint
from .rdp import freerdp_available, grab_rdp_frame
from .rtsp import ffmpeg_available, placeholder_rtsp_webp, probe_rtsp
from .screenshot import playwright_available, take_screenshot
from .target import DevicePin, Resolver, build_url, no_resolve, system_resolve
from .vnc import grab_vnc_frame
from .wordlist import discovery_paths

log = logging.getLogger(__name__)


class CaptureCancelled(Exception):
    pass


class CaptureContext:
    def __init__(self, capture_id: int):
        self.capture_id = capture_id
        self.cancel_event = threading.Event()

    @property
    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def check(self) -> None:
        if self.cancelled:
            raise CaptureCancelled()

    def cancel(self) -> None:
        self.cancel_event.set()


def exclusion_set(db: Session) -> AddressSet:
    out = AddressSet()
    for ex in db.scalars(select(Exclusion).where(Exclusion.enabled.is_(True))).all():
        try:
            out = out.union(AddressSet.from_specs(ex.value))  # IPs/ranges only: never resolved
        except TargetError:
            log.error("Invalid exclusion ignored during web capture: %s", ex.value[:80])
    return out


def _update(capture_id: int, **fields) -> None:
    with session_scope() as db:
        row = db.get(WebCapture, capture_id)
        if row is None:
            return
        for k, v in fields.items():
            setattr(row, k, v)


def _use_mock(cfg: WebCaptureSettings) -> bool:
    if cfg.force_mock:
        return True
    st = scanner_status()
    return st.effective_mode == "mock" or get_settings().app_env == "test"


# (probe or None, last error, skipped because the job deadline passed before the probe started)
ProbeOutcome = tuple[EndpointProbe | None, str | None, bool]


def _usable_probe(probe: EndpointProbe) -> bool:
    """At least one page of this device that shows an application (not an error/default page)."""
    return _app_strength(probe) > 0


_TAG_RE = re.compile(r"<script\b.*?</script>|<style\b.*?</style>|<[^>]+>", re.I | re.S)


def _has_content(pr) -> bool:
    """A title, or any visible text, on the page (an empty shell / blank default page has neither)."""
    return bool((pr.title or "").strip() or (pr.body_text or "").strip()
                or _TAG_RE.sub(" ", pr.html or "").strip())


def _app_strength(probe: EndpointProbe) -> int:
    """2: a usable page with a title or text; 1: usable but empty; 0: only error/default pages."""
    best = 0
    for pr in probe.pages:
        if pr.http_status is None or pr.external_redirect or unusable_page_reason(
                pr.http_status, pr.title, pr.html, pr.body_text, pr.auth_scheme):
            continue
        best = max(best, 2 if _has_content(pr) else 1)
    return best


def _app_title(probe: EndpointProbe) -> str:
    return next(((pr.title or "").strip().lower() for pr in probe.pages if (pr.title or "").strip()), "")


def _pick_probe(by_ip: EndpointProbe | None, by_name: list[EndpointProbe]) -> EndpointProbe | None:
    """The attempt that shows the real application. Every attempt connected to the device IP.

    The bare IP wins when it shows an application with content and no name shows a different one.
    A blank / default / empty IP answer, or a virtual host (name sent as Host/SNI) that serves a
    different application than the bare IP, makes the name's result win.
    """
    attempts = [p for p in (by_ip, *by_name) if p is not None]
    if not attempts:
        return None
    strong_name = next((p for p in by_name if _app_strength(p) == 2), None)
    if by_ip is not None and _app_strength(by_ip) == 2:
        if strong_name is None or _app_title(strong_name) == _app_title(by_ip):
            return by_ip
        return strong_name
    if strong_name is not None:
        return strong_name
    best = max(attempts, key=_app_strength)  # first (the IP) wins ties
    if _app_strength(best):
        return best
    return next((p for p in attempts if any(pr.http_status for pr in p.pages)), attempts[-1])


def _probe_http_endpoint(ep: dict, cfg: WebCaptureSettings, *, mock: bool, app_paths: list[str],
                         deadline: float, stop: Callable[[], bool],
                         resolve: Resolver = system_resolve) -> ProbeOutcome:
    """Probe one HTTP(S) endpoint at the device IP. Runs on a worker thread: no DB access.

    The connection always goes to ``ep["ip"]``. The plain IP is tried first, then each of the
    device's own names as Host/SNI only (virtual-host devices) until one shows an application;
    :func:`_pick_probe` keeps the real application. The connection stays on the IP whatever
    those names resolve to.
    """
    if time.monotonic() > deadline:
        return None, None, True
    if mock:
        if stop():
            raise CaptureCancelled()
        try:
            return mock_probe_endpoint(ep["scheme"], ep["ip"], ep["port"], ep["ip"]), None, False
        except CaptureCancelled:
            raise
        except Exception as exc:
            return None, str(exc) or exc.__class__.__name__, False
    pin = DevicePin(ep["ip"], tuple(ep["names"]), resolve)
    by_ip: EndpointProbe | None = None
    by_name: list[EndpointProbe] = []
    last_err = None
    for vhost in (None, *pin.names):
        if stop():
            raise CaptureCancelled()
        try:
            probe = probe_endpoint(
                ep["scheme"],
                pin,
                ep["port"],
                vhost=vhost,
                timeout=cfg.http_timeout_seconds,
                max_bytes=cfg.max_response_bytes,
                max_candidates=cfg.max_candidate_probes,
                max_pages=cfg.max_pages_per_endpoint,
                max_discovery=cfg.max_discovery_paths,
                app_paths=app_paths,
                verify_tls=False,
                cancel_check=stop,
            )
        except CaptureCancelled:
            raise
        except Exception as exc:
            last_err = str(exc) or exc.__class__.__name__  # httpx timeouts often have no message
            log.debug("probe %s:%s (Host %s) failed: %s", ep["ip"], ep["port"], vhost or ep["ip"], exc)
            continue
        if vhost is None:
            by_ip = probe
        else:
            by_name.append(probe)
            if _app_strength(probe) == 2:
                break  # a virtual host with a real application: enough to compare with the IP
    return _pick_probe(by_ip, by_name), last_err, False


class _ProbePrefetcher:
    """Probe upcoming HTTP(S) endpoints on a bounded pool (cfg.http_concurrency) while the job
    thread persists results and takes screenshots. Workers never touch the DB; results are
    consumed strictly in endpoint order, so pages/notes keep the sequential ordering."""

    def __init__(self, endpoints: list[dict], workers: int, probe: Callable[[dict, Callable[[], bool]], ProbeOutcome],
                 cancelled: Callable[[], bool]):
        self._queue = [(i, ep) for i, ep in enumerate(endpoints)
                       if ep["scheme"] not in ("rtsp", "rtsps", "rdp", "vnc")]
        self._pos = 0
        self._workers = max(1, workers)
        self._futures: dict[int, Future] = {}
        self._probe = probe
        self._halt = threading.Event()
        self._stop = lambda: self._halt.is_set() or cancelled()
        self._pool = ThreadPoolExecutor(max_workers=self._workers, thread_name_prefix="web-probe")

    def result(self, idx: int) -> ProbeOutcome:
        # Keep at most `workers` probes queued or running: the current endpoint plus look-ahead.
        while self._pos < len(self._queue) and (
            self._queue[self._pos][0] <= idx or len(self._futures) < self._workers
        ):
            i, ep = self._queue[self._pos]
            self._pos += 1
            self._futures[i] = self._pool.submit(self._probe, ep, self._stop)
        return self._futures.pop(idx).result()

    def close(self) -> None:
        """Abort look-ahead probes (they poll the stop flag) and wait for the workers to exit."""
        self._halt.set()
        self._pool.shutdown(wait=True, cancel_futures=True)


def run_web_capture(capture_id: int, ctx: CaptureContext) -> str:
    """Run a queued web capture synchronously. Returns final status."""
    started = time.monotonic()
    notes: list[str] = []
    screenshots_done = 0
    pages_done = 0
    had_failures = False
    browser_missing = False
    prefetch: _ProbePrefetcher | None = None
    # Hosts that did not fit this job (endpoint cap, screenshot budget, time limit), in IP order:
    # they are queued as a continuation job rather than dropped.
    deferred: list[str] = []
    handled = 0

    with session_scope() as db:
        job = db.get(WebCapture, capture_id)
        if job is None:
            return WEB_CAPTURE_FAILED
        if job.status == WEB_CAPTURE_CANCELLED:
            return WEB_CAPTURE_CANCELLED
        cfg = get_section(db, WebCaptureSettings)
        targets_text = job.targets
        mock = _use_mock(cfg)
        job.status = WEB_CAPTURE_RUNNING
        job.started_at = utcnow()
        job.stage = "resolving targets"
        job.progress = 0.02
        job.mock_mode = mock
        db.flush()

    try:
        ctx.check()
        try:
            targets = parse_ip_targets(targets_text)  # never a host name: no DNS picks a target
        except TargetError as exc:
            _update(capture_id, status=WEB_CAPTURE_FAILED, finished_at=utcnow(), stage=None,
                    error=str(exc), notes="Invalid targets.")
            return WEB_CAPTURE_FAILED

        with session_scope() as db:
            excl = exclusion_set(db)
            cfg = get_section(db, WebCaptureSettings)
            scope = load_scope(db)

        remaining = targets.subtract(excl)
        for ip in sorted(_ips(targets) - _ips(remaining)):
            notes.append(f"{ip}: skipped (exclusion list).")

        ips = _in_scope_ips(_ips(remaining), scope, notes)
        if len(ips) > cfg.max_addresses:
            _update(capture_id, status=WEB_CAPTURE_FAILED, finished_at=utcnow(), stage=None,
                    error=f"Too many addresses ({len(ips)}); maximum is {cfg.max_addresses}")
            return WEB_CAPTURE_FAILED

        _update(capture_id, stage="selecting endpoints", progress=0.08, target_count=len(ips))
        ctx.check()

        with session_scope() as db:
            cfg = get_section(db, WebCaptureSettings)
            endpoints, inv_notes = find_web_endpoints(db, ips, max_endpoints=cfg.max_endpoints,
                                                      deferred=deferred)
            notes.extend(inv_notes)
            job_row = db.get(WebCapture, capture_id)
            scope_kind = (getattr(job_row, "scope", None) or "all").lower()
            # Snapshot endpoint data while session open
            endpoint_data = [
                {
                    "device_id": e.device_id,
                    "device_port_id": e.device_port_id,
                    "ip": e.ip,
                    "port": e.port,
                    "service": e.service,
                    "product": e.product,
                    "scheme": e.scheme,
                    "names": list(e.names),  # labels only (Host/SNI); never a connection target
                    "network_id": e.network_id,
                }
                for e in endpoints
            ]
            # The device's own network decides: an IP inside another site's overlapping range is
            # not in this device's scope.
            endpoint_data = _endpoints_in_scope(endpoint_data, scope, notes)
            if scope_kind == "remote":
                endpoint_data = [e for e in endpoint_data if e["scheme"] in ("rdp", "vnc")]
            elif scope_kind == "web":
                endpoint_data = [e for e in endpoint_data if e["scheme"] not in ("rdp", "vnc")]
            capture_uuid = job_row.uuid
            mock = job_row.mock_mode
            discovery_app_paths = discovery_paths(db, cfg.discovery_wordlist_ids, cfg.discovery_builtin)

        _update(capture_id, endpoints_found=len(endpoint_data), stage="probing", progress=0.15)

        if not endpoint_data:
            status = WEB_CAPTURE_COMPLETED
            empty_msg = {
                "remote": "No open RDP or VNC endpoints found in current inventory for these targets.",
                "web": "No known HTTP(S) or RTSP endpoints found in current inventory.",
            }.get(scope_kind, "No known web or RTSP endpoints found in current inventory.")
            _update(
                capture_id,
                status=status,
                finished_at=utcnow(),
                stage=None,
                progress=1.0,
                notes="\n".join(notes) or empty_msg,
                pages_captured=0,
                screenshots_captured=0,
            )
            return status

        deadline = started + cfg.max_job_minutes * 60
        shot_budget = cfg.max_screenshots_per_job
        browser_ok = playwright_available() if not mock else True
        ffmpeg_ok = ffmpeg_available() if not mock else True
        if not browser_ok and not mock:
            browser_missing = True
            notes.append("Chromium unavailable; HTTP metadata captured without screenshots.")
        if not ffmpeg_ok and not mock and any(e["scheme"] in ("rtsp", "rtsps") for e in endpoint_data):
            notes.append("ffmpeg unavailable; RTSP endpoints recorded without frames or live proxy.")
        if not mock and any(e["scheme"] == "rdp" for e in endpoint_data) and not freerdp_available():
            notes.append("freerdp unavailable; RDP endpoints recorded without screenshots.")

        # (ip, landing URL) -> (status, relpath, error, auth scheme) of a screenshot already taken in this job,
        # so e.g. http:80 redirecting to the https:443 page reuses that image instead of reloading it
        shot_cache: dict[tuple[str, str], tuple[str, str | None, str | None, str | None]] = {}
        total = len(endpoint_data)
        # Mock captures never touch DNS; real ones only resolve names to check where they point.
        resolve = no_resolve if mock else system_resolve
        prefetch = _ProbePrefetcher(
            endpoint_data,
            cfg.http_concurrency,
            lambda ep, stop: _probe_http_endpoint(ep, cfg, mock=mock, app_paths=discovery_app_paths,
                                                  deadline=deadline, stop=stop, resolve=resolve),
            cancelled=lambda: ctx.cancelled,
        )
        started_ips: set[str] = set()
        blocked_noted: set[tuple[str, int]] = set()
        elsewhere_by_ip: dict[str, dict[str, list[str]] | None] = {}
        for idx, ep in enumerate(endpoint_data):
            new_host = ep["ip"] not in started_ips
            out_of_time = time.monotonic() > deadline
            # Budget is checked between hosts so a host is never split across jobs.
            out_of_shots = new_host and shot_budget <= 0 < screenshots_done
            if out_of_time or out_of_shots:
                rest = _hosts_from(endpoint_data, idx)
                deferred[:0] = rest
                notes.append(("Job time limit" if out_of_time else "Screenshot budget")
                             + f" reached; {len(rest)} host(s) deferred.")
                break
            started_ips.add(ep["ip"])
            handled += 1
            ctx.check()
            if ep["ip"] not in elsewhere_by_ip:
                # Informational: the device's name points at another address. That address is never
                # captured or scanned; this device is captured at its own IP regardless.
                elsewhere = DevicePin(ep["ip"], tuple(ep["names"]), resolve).elsewhere() or None
                elsewhere_by_ip[ep["ip"]] = elsewhere
                for name, addrs in (elsewhere or {}).items():
                    notes.append(f"{ep['ip']}: name {name} resolves to {', '.join(addrs)}, not to this device; "
                                 "captured by IP only.")
            ep["elsewhere"] = elsewhere_by_ip[ep["ip"]]
            _update(
                capture_id,
                stage=f"probing {ep['ip']}:{ep['port']}",
                progress=0.15 + 0.7 * (idx / max(total, 1)),
            )

            pin = DevicePin(ep["ip"], tuple(ep["names"]), resolve)

            # --- RTSP / RTSPS: frame grab (and later live MJPEG via API) -----------------
            if ep["scheme"] in ("rtsp", "rtsps"):
                pages_done, screenshots_done, shot_budget, had_failures = _capture_rtsp_endpoint(
                    capture_id=capture_id,
                    capture_uuid=capture_uuid,
                    ep=ep,
                    ctx=ctx,
                    mock=mock,
                    ffmpeg_ok=ffmpeg_ok,
                    shot_budget=shot_budget,
                    timeout=cfg.http_timeout_seconds,
                    pages_done=pages_done,
                    screenshots_done=screenshots_done,
                    had_failures=had_failures,
                    notes=notes,
                )
                continue

            # --- RDP / VNC: still grab, empty-auth only (no credential guessing) -----------
            if ep["scheme"] in ("rdp", "vnc"):
                pages_done, screenshots_done, shot_budget, had_failures = _capture_remote_desktop(
                    capture_id=capture_id,
                    capture_uuid=capture_uuid,
                    ep=ep,
                    ctx=ctx,
                    mock=mock,
                    shot_budget=shot_budget,
                    timeout=cfg.http_timeout_seconds,
                    pages_done=pages_done,
                    screenshots_done=screenshots_done,
                    had_failures=had_failures,
                    notes=notes,
                )
                continue

            probe, last_err, expired = prefetch.result(idx)
            ctx.check()
            if expired:
                rest = _hosts_from(endpoint_data, idx)
                deferred[:0] = rest
                notes.append(f"Job time limit reached; {len(rest)} host(s) deferred.")
                break
            if probe is None:
                had_failures = True
                reason = last_err or "no response"
                notes.append(f"{ep['ip']}:{ep['port']}: probe failed ({reason}).")
                # Keep the endpoint in the gallery as unavailable (reason in capture_error) rather than
                # dropping it: a slow or broken site never blocks the job, and stays visible.
                with session_scope() as db:
                    db.add(WebPage(
                        capture_id=capture_id, device_id=ep["device_id"], device_port_id=ep["device_port_id"],
                        ip=ep["ip"], port=ep["port"], scheme=ep["scheme"], host_used=ep["ip"], kind=WEB_PAGE_HOME,
                        url=build_url(ep["scheme"], ep["ip"], ep["port"]), http_status=None,
                        screenshot_status=SCREENSHOT_SKIPPED, capture_error=(UNAVAILABLE_PREFIX + reason)[:500],
                        name_elsewhere=ep["elsewhere"],
                    ))
                pages_done += 1
                continue

            # Persist pages + screenshots
            with session_scope() as db:
                job = db.get(WebCapture, capture_id)
                if job is None or job.status == WEB_CAPTURE_CANCELLED:
                    raise CaptureCancelled()
                for pr in probe.pages:
                    page_uuid = new_uuid()
                    shot_status = SCREENSHOT_NOT_REQUESTED
                    shot_path = None
                    shot_err = pr.error
                    want_shot = shot_budget > 0 and not pr.external_redirect and (
                        pr.http_status is not None or pr.html
                    )
                    error_reason = unusable_page_reason(
                        pr.http_status, pr.title, pr.html, getattr(pr, "body_text", None), pr.auth_scheme
                    )
                    if pr.external_redirect:
                        shot_status = SCREENSHOT_NOT_REQUESTED
                        shot_err = shot_err or "redirect outside target"
                    elif error_reason:
                        # error, unresolved redirect, no response, or a default server page:
                        # nothing worth a screenshot
                        shot_status = SCREENSHOT_SKIPPED
                        shot_err = shot_err or error_reason
                    elif want_shot:
                        if mock:
                            write_screenshot(capture_uuid, page_uuid, placeholder_image())
                            shot_status = SCREENSHOT_CAPTURED
                            shot_path = f"{capture_uuid}/{page_uuid}.webp"
                            shot_budget -= 1
                            screenshots_done += 1
                        elif browser_missing:
                            shot_status = SCREENSHOT_SKIPPED
                            shot_err = "Chromium unavailable"
                        else:
                            # Screenshot outside long DB transaction
                            pass  # filled below after commit prep
                    row = WebPage(
                        uuid=page_uuid,
                        capture_id=capture_id,
                        device_id=ep["device_id"],
                        device_port_id=ep["device_port_id"],
                        ip=ep["ip"],
                        port=ep["port"],
                        scheme=probe.scheme,
                        host_used=pr.vhost or probe.host_used,
                        virtual_host=pr.vhost,  # the name sent as Host/SNI (the connection was the IP)
                        kind=pr.kind,
                        url=pr.url,
                        final_url=pr.final_url,
                        redirect_target=pr.redirect_target,
                        external_redirect=pr.external_redirect,
                        http_status=pr.http_status,
                        title=pr.title,
                        content_type=pr.content_type,
                        server_header=pr.server_header,
                        tls_verified=pr.tls_verified,
                        screenshot_status=shot_status,
                        screenshot_relpath=shot_path,
                        capture_error=shot_err,
                        auth_scheme=pr.auth_scheme,
                        name_elsewhere=ep["elsewhere"],
                    )
                    db.add(row)
                    pages_done += 1
                    if pr.error and pr.http_status is None and not pr.external_redirect:
                        had_failures = True
                # Enrich inventory product when a local LLM API was fingerprinted
                hint = next((p.product_hint for p in probe.pages if getattr(p, "product_hint", None)), None)
                if hint:
                    dport = db.get(DevicePort, ep["device_port_id"])
                    if dport is not None and (not dport.product or dport.product.lower() in ("http", "https", "unknown")):
                        dport.product = hint
                        if not dport.service or "http" not in dport.service.lower():
                            dport.service = dport.service or "http"
                db.flush()
                # Collect pages needing real screenshots
                pending = [
                    p for p in db.scalars(select(WebPage).where(WebPage.capture_id == capture_id)).all()
                    if p.ip == ep["ip"] and p.port == ep["port"] and p.screenshot_status == SCREENSHOT_NOT_REQUESTED
                    and not p.external_redirect and shot_budget > 0 and not mock and not browser_missing
                    and (p.http_status is not None or p.title)
                ]
                # Limit pending by remaining budget and max pages already handled
                pending = pending[:shot_budget]

            if not mock and not browser_missing:
                for page_id_info in pending:
                    ctx.check()
                    if shot_budget <= 0:
                        break
                    with session_scope() as db:
                        page = db.get(WebPage, page_id_info.id)
                        if page is None:
                            continue
                        target_url = page.final_url or page.url
                        vhost = page.host_used if page.host_used != ep["ip"] else None
                        page_uuid = page.uuid
                        cap_uuid = capture_uuid
                    cache_key = (ep["ip"], target_url.rstrip("/"), vhost)
                    cached = shot_cache.get(cache_key)
                    if cached is not None:
                        with session_scope() as db:
                            page = db.get(WebPage, page_id_info.id)
                            if page is not None:
                                (page.screenshot_status, page.screenshot_relpath, page.capture_error,
                                 auth_scheme) = cached
                                _mark_auth(page, auth_scheme)
                        continue
                    result, vhost = _screenshot_by_ip(target_url, pin, vhost, cfg, ctx)
                    if result.blocked and (ep["ip"], ep["port"]) not in blocked_noted:
                        blocked_noted.add((ep["ip"], ep["port"]))
                        notes.append(f"{ep['ip']}:{ep['port']}: blocked requests to other servers ({OUT_OF_SCOPE}): "
                                     + ", ".join(result.blocked[:5]) + (" ..." if len(result.blocked) > 5 else ""))
                    with session_scope() as db:
                        page = db.get(WebPage, page_id_info.id)
                        if page is None:
                            continue
                        if vhost and vhost != page.host_used:
                            page.host_used = page.virtual_host = vhost  # the app is on this virtual host
                        if result.left_device:
                            # Sent on to another server: recorded as information, never captured here
                            page.redirect_target = result.left_device
                            page.external_redirect = True
                        _mark_auth(page, result.auth_scheme)
                        _mark_landing(page, result.final_url, result.title)
                        if result.status == "captured" and result.data:
                            try:
                                rel = write_screenshot(cap_uuid, page_uuid, result.data)
                                page.screenshot_status = SCREENSHOT_CAPTURED
                                page.screenshot_relpath = rel
                                shot_budget -= 1
                                screenshots_done += 1
                                shot_cache[cache_key] = (SCREENSHOT_CAPTURED, rel, page.capture_error, result.auth_scheme)
                            except Exception:
                                page.screenshot_status = SCREENSHOT_FAILED
                                page.capture_error = "screenshot save failed"
                                had_failures = True
                        elif result.status == "skipped":
                            page.screenshot_status = SCREENSHOT_SKIPPED
                            page.capture_error = result.error
                            # Browser-rendered title can expose SPA soft-404s the probe HTML missed
                            if not page.title and getattr(result, "title", None):
                                page.title = result.title
                            if result.error in (BLANK_PAGE_REASON,) or (
                                result.error
                                and (
                                    result.error.startswith("default server page")
                                    or result.error.startswith("error page")
                                    or result.error == "redirect"
                                    or result.error.startswith("redirect ")
                                )
                            ):
                                shot_cache[cache_key] = (SCREENSHOT_SKIPPED, None, result.error, result.auth_scheme)
                            if result.error == "Chromium unavailable":
                                browser_missing = True
                        else:
                            page.screenshot_status = SCREENSHOT_FAILED
                            page.capture_error = result.error or "screenshot failed"
                            had_failures = True

        prefetch.close()
        ctx.check()
        if deferred:
            if handled:
                cont_id = _queue_continuation(capture_id, list(dict.fromkeys(deferred)))
                notes.append(f"Continued in capture #{cont_id} for {len(set(deferred))} host(s).")
            else:
                had_failures = True  # nothing fit at all: report instead of looping
        status = WEB_CAPTURE_PARTIAL if (had_failures or browser_missing) else WEB_CAPTURE_COMPLETED
        if pages_done == 0 and had_failures:
            status = WEB_CAPTURE_PARTIAL
        _update(
            capture_id,
            status=status,
            finished_at=utcnow(),
            stage=None,
            progress=1.0,
            pages_captured=pages_done,
            screenshots_captured=screenshots_done,
            notes="\n".join(notes) or None,
        )
        from ..intel import after_web_capture  # core.intel imports this package

        after_web_capture(capture_id)
        log.info(
            "web capture %s %s in %.1fs: %d pages, %d screenshots",
            capture_id, status, time.monotonic() - started, pages_done, screenshots_done,
        )
        return status

    except CaptureCancelled:
        _update(
            capture_id,
            status=WEB_CAPTURE_CANCELLED,
            finished_at=utcnow(),
            stage=None,
            pages_captured=pages_done,
            screenshots_captured=screenshots_done,
            notes=("\n".join(notes) + "\nCancelled by user." if notes else "Cancelled by user."),
        )
        return WEB_CAPTURE_CANCELLED
    except Exception:
        log.exception("web capture %s crashed", capture_id)
        _update(
            capture_id,
            status=WEB_CAPTURE_FAILED,
            finished_at=utcnow(),
            stage=None,
            error=INTERNAL_ERROR,
            notes="\n".join(notes) or None,
        )
        return WEB_CAPTURE_FAILED
    finally:
        if prefetch is not None:
            prefetch.close()


def _ips(aset: AddressSet) -> set[str]:
    return set(aset.addresses())


# Out-of-scope addresses named one by one in the job notes; the rest are counted.
_SCOPE_NOTE_LIMIT = 20


def _in_scope_ips(ips: set[str], scope: Scope, notes: list[str]) -> set[str]:
    """Only addresses inside the configured network ranges; the others are noted, never contacted."""
    out = {ip for ip in ips if scope.allows(ip)}
    skipped = sorted(ips - out, key=ip_sort_key)
    for ip in skipped[:_SCOPE_NOTE_LIMIT]:
        notes.append(f"{ip}: skipped, {scope.reason(ip)}; never contacted.")
    if len(skipped) > _SCOPE_NOTE_LIMIT:
        notes.append(f"{len(skipped) - _SCOPE_NOTE_LIMIT} more address(es) skipped, {OUT_OF_SCOPE}.")
    return out


def _endpoints_in_scope(endpoint_data: list[dict], scope: Scope, notes: list[str]) -> list[dict]:
    """Endpoints whose IP lies inside the ranges of the device's own network."""
    kept, noted = [], set()
    for e in endpoint_data:
        why = scope.reason(e["ip"], e.get("network_id"))
        if why is None:
            kept.append(e)
        elif e["ip"] not in noted:
            noted.add(e["ip"])
            notes.append(f"{e['ip']}: skipped, {why}; never contacted.")
    return kept


def _capture_rtsp_endpoint(
    *,
    capture_id: int,
    capture_uuid: str,
    ep: dict,
    ctx: CaptureContext,
    mock: bool,
    ffmpeg_ok: bool,
    shot_budget: int,
    timeout: float,
    pages_done: int,
    screenshots_done: int,
    had_failures: bool,
    notes: list[str],
) -> tuple[int, int, int, bool]:
    """Probe one RTSP endpoint, persist a stream page, optionally store a still frame."""
    scheme = ep["scheme"] if ep["scheme"] in ("rtsp", "rtsps") else "rtsp"
    host = ep["ip"]  # RTSP has no Host header: the device IP is the only target
    url = f"{scheme}://{host}:{ep['port']}/" if ep["port"] != 554 else f"{scheme}://{host}/"
    shot_status = SCREENSHOT_SKIPPED
    shot_path = None
    shot_err: str | None = None
    phash_val: str | None = None
    ocr_val: str | None = None
    page_uuid = new_uuid()
    title = "RTSP stream"
    content_type = "application/rtsp"
    server_header = (ep.get("service") or "rtsp")

    if mock:
        probe = mock_rtsp_endpoint(scheme, host, ep["port"])
        pr = probe.pages[0]
        url = pr.url
        host = probe.host_used
        title = pr.title or title
        content_type = pr.content_type or content_type
        server_header = pr.server_header or server_header
        if shot_budget > 0:
            data = placeholder_rtsp_webp()
            write_screenshot(capture_uuid, page_uuid, data)
            shot_status = SCREENSHOT_CAPTURED
            shot_path = f"{capture_uuid}/{page_uuid}.webp"
            shot_budget -= 1
            screenshots_done += 1
            phash_val, ocr_val = average_hash(data), ocr_text(data)
    elif not ffmpeg_ok:
        shot_status = SCREENSHOT_SKIPPED
        shot_err = "ffmpeg unavailable"
        notes.append(f"{ep['ip']}:{ep['port']}: RTSP recorded without frame (ffmpeg unavailable).")
    else:
        found = probe_rtsp(
            scheme,
            [ep["ip"]],
            ep["port"],
            timeout=max(timeout, 8.0),
            cancel_check=lambda: ctx.cancelled,
        )
        if found is None:
            had_failures = True
            shot_status = SCREENSHOT_FAILED
            shot_err = "no RTSP stream responded"
            notes.append(f"{ep['ip']}:{ep['port']}: RTSP probe failed (no stream).")
        else:
            url = found.url
            host = found.host_used
            frame = found.frame
            if frame.status == "captured" and frame.data and shot_budget > 0:
                try:
                    shot_path = write_screenshot(capture_uuid, page_uuid, frame.data)
                    shot_status = SCREENSHOT_CAPTURED
                    shot_budget -= 1
                    screenshots_done += 1
                    phash_val = average_hash(frame.data)
                    ocr_val = ocr_text(frame.data)
                except Exception:
                    shot_status = SCREENSHOT_FAILED
                    shot_err = "screenshot save failed"
                    had_failures = True
                    phash_val = ocr_val = None
            elif frame.status == "skipped":
                shot_status = SCREENSHOT_SKIPPED
                shot_err = frame.error
            else:
                shot_status = SCREENSHOT_FAILED
                shot_err = frame.error or "RTSP frame failed"
                had_failures = True

    with session_scope() as db:
        job = db.get(WebCapture, capture_id)
        if job is None or job.status == WEB_CAPTURE_CANCELLED:
            raise CaptureCancelled()
        db.add(
            WebPage(
                uuid=page_uuid,
                capture_id=capture_id,
                device_id=ep["device_id"],
                device_port_id=ep["device_port_id"],
                ip=ep["ip"],
                port=ep["port"],
                scheme=scheme,
                host_used=host,
                kind=WEB_PAGE_STREAM,
                url=url,
                final_url=url,
                redirect_target=None,
                external_redirect=False,
                http_status=None,
                title=title,
                content_type=content_type,
                server_header=server_header,
                tls_verified=None,
                screenshot_status=shot_status,
                screenshot_relpath=shot_path,
                capture_error=shot_err,
                phash=phash_val,
                ocr_text=ocr_val,
                name_elsewhere=ep["elsewhere"],
            )
        )
        pages_done += 1
    return pages_done, screenshots_done, shot_budget, had_failures


def _capture_remote_desktop(
    *,
    capture_id: int,
    capture_uuid: str,
    ep: dict,
    ctx: CaptureContext,
    mock: bool,
    shot_budget: int,
    timeout: float,
    pages_done: int,
    screenshots_done: int,
    had_failures: bool,
    notes: list[str],
) -> tuple[int, int, int, bool]:
    """Capture an open RDP or VNC service (empty credentials only)."""
    scheme = ep["scheme"]
    host = ep["ip"]
    url = f"{scheme}://{host}:{ep['port']}"
    page_uuid = new_uuid()
    title = "RDP desktop" if scheme == "rdp" else "VNC desktop"
    shot_status = SCREENSHOT_SKIPPED
    shot_path = None
    shot_err: str | None = None
    phash_val: str | None = None
    ocr_val: str | None = None
    frame_data: bytes | None = None

    if mock:
        if shot_budget > 0:
            frame_data = placeholder_image()
            write_screenshot(capture_uuid, page_uuid, frame_data)
            shot_status = SCREENSHOT_CAPTURED
            shot_path = f"{capture_uuid}/{page_uuid}.webp"
            shot_budget -= 1
            screenshots_done += 1
    elif scheme == "rdp":
        if not freerdp_available():
            shot_err = "freerdp unavailable"
            notes.append(f"{ep['ip']}:{ep['port']}: RDP recorded without frame (freerdp unavailable).")
        else:
            frame = grab_rdp_frame(ep["ip"], ep["port"], timeout=max(timeout, 10.0))
            if frame.status == "captured" and frame.data and shot_budget > 0:
                frame_data = frame.data
                shot_path = write_screenshot(capture_uuid, page_uuid, frame.data)
                shot_status = SCREENSHOT_CAPTURED
                shot_budget -= 1
                screenshots_done += 1
            else:
                shot_status = SCREENSHOT_SKIPPED if frame.auth_required or frame.status == "skipped" else SCREENSHOT_FAILED
                shot_err = frame.error or "rdp frame failed"
                if frame.auth_required:
                    notes.append(f"{ep['ip']}:{ep['port']}: RDP requires auth (skipped; no credential guessing).")
                elif frame.status == "failed":
                    had_failures = True
    else:  # vnc: built-in RFB client, no external tool needed
        frame = grab_vnc_frame(ep["ip"], ep["port"], timeout=max(timeout, 10.0))
        if frame.status == "captured" and frame.data and shot_budget > 0:
            frame_data = frame.data
            shot_path = write_screenshot(capture_uuid, page_uuid, frame.data)
            shot_status = SCREENSHOT_CAPTURED
            shot_budget -= 1
            screenshots_done += 1
        else:
            shot_status = SCREENSHOT_SKIPPED if frame.auth_required or frame.status == "skipped" else SCREENSHOT_FAILED
            shot_err = frame.error or "vnc frame failed"
            if frame.auth_required:
                notes.append(f"{ep['ip']}:{ep['port']}: VNC requires a password (skipped).")
            elif frame.status == "failed":
                had_failures = True

    if frame_data is not None:
        phash_val, ocr_val = average_hash(frame_data), ocr_text(frame_data)

    with session_scope() as db:
        job = db.get(WebCapture, capture_id)
        if job is None or job.status == WEB_CAPTURE_CANCELLED:
            raise CaptureCancelled()
        db.add(WebPage(
            uuid=page_uuid, capture_id=capture_id, device_id=ep["device_id"],
            device_port_id=ep["device_port_id"], ip=ep["ip"], port=ep["port"],
            scheme=scheme, host_used=host, kind=WEB_PAGE_STREAM, url=url, final_url=url,
            redirect_target=None, external_redirect=False, http_status=None, title=title,
            content_type=f"application/{scheme}", server_header=ep.get("service") or scheme,
            tls_verified=None, screenshot_status=shot_status, screenshot_relpath=shot_path,
            capture_error=shot_err, phash=phash_val, ocr_text=ocr_val, name_elsewhere=ep["elsewhere"],
        ))
        pages_done += 1
    return pages_done, screenshots_done, shot_budget, had_failures


def _screenshot_by_ip(url: str, pin: DevicePin, vhost: str | None, cfg: WebCaptureSettings,
                      ctx: CaptureContext):
    """Screenshot at the device IP; returns (result, virtual host used).

    A uniformly blank screenshot of the bare IP is often the empty default site of a server that
    routes by name: the device's own names are then tried as Host/SNI (still at the device IP),
    and the first real (non-blank) page wins.
    """
    def shot(name: str | None):
        return take_screenshot(
            url,
            pin=pin,
            vhost=name,
            timeout_ms=int(cfg.browser_timeout_seconds * 1000),
            settle_ms=int(cfg.page_settle_seconds * 1000),
            cancel_check=lambda: ctx.cancelled,
        )

    result = shot(vhost)
    if vhost is None and result.status == "skipped" and result.error == BLANK_PAGE_REASON:
        for name in pin.names:
            ctx.check()
            retry = shot(name)
            if retry.status == "captured":
                return retry, name
    return result, vhost


def _mark_landing(page: WebPage, final_url: str | None, title: str | None) -> None:
    """The browser was sent on to another internal host (typically the SSO login page)."""
    if not final_url or _host_port(final_url) == _host_port(page.final_url or page.url):
        return
    page.redirect_target = final_url
    if looks_like_login_url(final_url) or looks_like_login_html(None, title):
        page.kind = WEB_PAGE_LOGIN


def _host_port(url: str) -> tuple[str, int | None]:
    try:
        u = urlsplit(url)
        return (u.hostname or "").lower(), u.port
    except ValueError:
        return "", None


def _hosts_from(endpoint_data: list[dict], idx: int) -> list[str]:
    """Distinct IPs of endpoints from ``idx`` on, in order (the current host included)."""
    return list(dict.fromkeys(e["ip"] for e in endpoint_data[idx:]))


def _queue_continuation(capture_id: int, ips: list[str]) -> int:
    """Queue the hosts a job could not fit as a new job with the same scope and requester."""
    with session_scope() as db:
        job = db.get(WebCapture, capture_id)
        cont = WebCapture(
            status=WEB_CAPTURE_QUEUED,
            targets=",".join(ips),
            target_count=len(ips),
            scope=job.scope,
            requested_by=job.requested_by,
            mock_mode=job.mock_mode,
            notes=f"Continuation of capture #{capture_id} (job limits).",
        )
        db.add(cont)
        db.flush()
        log.info("web capture %s: %d host(s) continued in capture %s", capture_id, len(ips), cont.id)
        return cont.id


def _mark_auth(page: WebPage, auth_scheme: str | None) -> None:
    """The browser hit an HTTP auth challenge (page or its API calls): a login-protected app."""
    if auth_scheme:
        page.auth_scheme = page.auth_scheme or auth_scheme
        page.kind = WEB_PAGE_LOGIN


def delete_web_capture(db: Session, capture: WebCapture) -> None:
    delete_capture_files(capture.uuid)
    db.delete(capture)
