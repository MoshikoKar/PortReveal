"""End-to-end: a page captured through a host name (older versions) is flagged on the device's Web
preview as pending recapture, titles are IP-first, and "Open live" goes to the device IP, never to the
name (no link on the page names it).

Reuses the live app + headless Chromium fixtures from test_e2e_smoke. Marked `e2e`; run with
`npm run test:e2e`.
"""

from __future__ import annotations

import pytest

from tests.test_e2e_smoke import _sign_in, browser, live_app  # noqa: F401  (pytest fixtures)

pytestmark = pytest.mark.e2e

DEVICE_IP = "10.0.3.41"
NAME = "host1.site-b.example"


def _seed_page_captured_by_name(database_url: str) -> str:
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    from app.db import utcnow
    from app.models import DEVICE_ACTIVE, WEB_CAPTURE_COMPLETED, Device, WebCapture, WebPage

    engine = create_engine(database_url, connect_args={"check_same_thread": False})
    with Session(engine) as db:
        dev = db.scalar(select(Device).where(Device.current_ip == DEVICE_IP))
        if dev is None:
            dev = Device(current_ip=DEVICE_IP, hostname=NAME, status=DEVICE_ACTIVE,
                         first_seen=utcnow(), last_seen=utcnow())
            cap = WebCapture(status=WEB_CAPTURE_COMPLETED, targets=DEVICE_IP, requested_by="e2e")
            db.add_all([dev, cap])
            db.flush()
            db.add(WebPage(capture_id=cap.id, device_id=dev.id, ip=DEVICE_IP, port=8080, scheme="http",
                           host_used=NAME, kind="home", url=f"http://{NAME}:8080/", final_url=f"http://{NAME}:8080/",
                           http_status=200, title="Placeholder app", screenshot_status="skipped",
                           captured_by_name=True, name_elsewhere={NAME: ["192.0.2.10"]}))
            db.commit()
        uuid = dev.uuid
    engine.dispose()
    return uuid


def test_page_captured_by_name_is_pending_recapture_ip_first_and_opens_by_ip(live_app, browser):  # noqa: F811
    from playwright.sync_api import expect

    uuid = _seed_page_captured_by_name(live_app["database_url"])
    base = live_app["base"]
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    try:
        _sign_in(page, base)
        page.goto(f"{base}/devices/{uuid}/web")
        expect(page.get_by_text("captured through the host name", exact=False)).to_be_visible(timeout=15_000)
        expect(page.get_by_text("pending recapture", exact=True).first).to_be_visible()
        expect(page.get_by_text("Name resolves elsewhere", exact=False)).to_be_visible()
        # IP first in the title and breadcrumb; the name only as a secondary label
        expect(page.locator("h1 .page-title-ellipsis")).to_have_text(DEVICE_IP)
        expect(page.locator(".page-head-main .muted.small")).to_contain_text(DEVICE_IP)
        live = page.get_by_role("link", name="Open live ↗")
        expect(live).to_have_attribute("href", f"http://{DEVICE_IP}:8080/")
        expect(page.get_by_role("heading", name=f"http://{DEVICE_IP}:8080")).to_be_visible()
        expect(page.locator(f'a[href*="{NAME}"]')).to_have_count(0)
        expect(page.get_by_role("button", name="Copy name URL")).to_be_visible()
        # No horizontal scroll from the longer labels
        assert page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
        assert not errors, errors
    finally:
        page.close()
