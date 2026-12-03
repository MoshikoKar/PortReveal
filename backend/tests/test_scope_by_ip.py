"""Scope is the configured network ranges; a host name never chooses a target, an identity or a link.

Names repeat between sites and the same FQDN can exist in another site's internal DNS and on the
public internet (third-party server). Every test here uses a fake resolver where that is the case.
"""
from __future__ import annotations

import importlib.util
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.identity import match_hosts
from app.core.scope import OUT_OF_SCOPE, Scope, load_scope
from app.core.web_capture.auto import queue_name_recapture
from app.core.web_capture.screenshot import is_blank_image, make_route_handler
from app.core.web_capture.target import DevicePin
from app.main import app
from app.models import Device, DevicePort, WebCapture, WebPage
from app.netutils import AddressSet
from app.scanner.types import HostObservation
from app.settings_store import WebCaptureSettings, put_section
from tests.helpers import ScriptedScanner, host, make_network, port, scan
from tests.test_api import csrf, setup_admin
from tests.test_web_capture_by_ip import _ep, _html, _probe, fake_resolver, http_log  # noqa: F401

DEVICE_IP = "10.0.0.41"
NAME = "host1.site-b.example"
OTHER_SITE_IP = "10.0.1.41"  # the same name in another site's internal DNS
EXTERNAL_IP = "192.0.2.10"   # the same name on the public internet: a third party's server
SPLIT = fake_resolver({NAME: (OTHER_SITE_IP, EXTERNAL_IP)})

APP_HTML = "<html><head><title>Device console</title></head><body>Device console</body></html>"
OTHER_APP_HTML = "<html><head><title>Virtual host app</title></head><body>Virtual host app</body></html>"
BLANK_HTML = "<html><head></head><body></body></html>"


def client_ctx():
    from app.api.auth import limiter

    limiter.reset()
    return TestClient(app)


# --- connection target ------------------------------------------------------------------------

def test_name_in_two_dns_views_never_changes_where_the_probe_connects(http_log):  # noqa: F811
    resolve = fake_resolver({NAME: (OTHER_SITE_IP, EXTERNAL_IP)})
    http_log["handler"] = lambda req: _html(BLANK_HTML if req.headers["host"].startswith(DEVICE_IP) else APP_HTML)

    probe, _, _ = _probe(_ep(scheme="https", port_no=8443), resolve)

    assert {r["connect"] for r in http_log["requests"]} == {DEVICE_IP}
    assert OTHER_SITE_IP not in str(http_log["requests"]) and EXTERNAL_IP not in str(http_log["requests"])
    assert resolve.calls == []  # no DNS lookup decides anything about the connection
    # Blank bare-IP page: the name's virtual host shows the app, still reached at the device IP
    assert probe.host_used == NAME and probe.pages[0].title == "Device console"
    named = [r for r in http_log["requests"] if r["host_header"] == f"{NAME}:8443"]
    assert named and all(r["sni"] == NAME for r in named)  # SNI = name for a virtual-host HTTPS device


def test_virtual_host_with_a_different_app_wins_over_the_bare_ip(http_log):  # noqa: F811
    http_log["handler"] = lambda req: _html(OTHER_APP_HTML if req.headers["host"].startswith(NAME) else APP_HTML)

    probe, _, _ = _probe(_ep(), SPLIT)

    assert probe.host_used == NAME and probe.pages[0].title == "Virtual host app"
    assert {r["connect"] for r in http_log["requests"]} == {DEVICE_IP}


def test_same_app_on_ip_and_name_keeps_the_ip(http_log):  # noqa: F811
    http_log["handler"] = lambda req: _html(APP_HTML)

    probe, _, _ = _probe(_ep(), SPLIT)

    assert probe.host_used == DEVICE_IP and probe.pages[0].vhost is None


# --- scope guard ------------------------------------------------------------------------------

def test_scope_is_the_ranges_of_the_device_network():
    scope = Scope({1: ("Site A", AddressSet.from_specs("10.0.0.0/24")), 2: ("Site B", AddressSet.from_specs("10.0.1.0/24"))})
    assert scope.allows(DEVICE_IP) and scope.allows(DEVICE_IP, 1)
    assert not scope.allows(EXTERNAL_IP)
    assert scope.reason(EXTERNAL_IP).startswith(OUT_OF_SCOPE)
    # Inside a configured range, but not the device's own network: another site's address
    assert scope.allows(OTHER_SITE_IP) and not scope.allows(OTHER_SITE_IP, 1)
    assert "Site A" in scope.reason(OTHER_SITE_IP, 1)


def test_out_of_range_target_is_never_captured(db_env, db):
    with client_ctx() as client:
        setup_admin(client)
        net = make_network(db, "10.0.0.0/24", name="Scoped")
        scan(ScriptedScanner([host(DEVICE_IP, [port(8080, "http")], hostname=NAME)]), network_id=net.id)
        put_section(db, WebCaptureSettings(auto_after_scan=False))
        db.commit()

        r = client.post("/api/web-captures", json={"targets": f"{DEVICE_IP},{EXTERNAL_IP}"}, headers=csrf(client))
        assert r.status_code == 200, r.text
        job = client.get(f"/api/web-captures/{r.json()['capture']['id']}").json()
        assert f"{EXTERNAL_IP}: skipped, {OUT_OF_SCOPE}" in job["notes"]
        assert {p["ip"] for p in job["pages"]} == {DEVICE_IP}

        r = client.post("/api/web-captures", json={"targets": EXTERNAL_IP}, headers=csrf(client))
        assert r.status_code == 422 and "configured network ranges" in r.text


def test_device_outside_its_own_network_range_is_skipped(db_env, db):
    net_a = make_network(db, "10.0.0.0/24", name="Site A")
    make_network(db, "10.0.1.0/24", name="Site B")
    scan(ScriptedScanner([host(OTHER_SITE_IP, [port(8080, "http")])]), targets=OTHER_SITE_IP)
    dev = db.scalar(select(Device).where(Device.current_ip == OTHER_SITE_IP))
    dev.network_id = net_a.id  # recorded in Site A, now at an address of Site B
    put_section(db, WebCaptureSettings(auto_after_scan=False))
    db.commit()

    with client_ctx() as client:
        setup_admin(client)
        r = client.post("/api/web-captures", json={"device_uuids": [dev.uuid]}, headers=csrf(client))
        job = client.get(f"/api/web-captures/{r.json()['capture']['id']}").json()
    assert job["pages"] == []
    assert f"{OTHER_SITE_IP}: skipped, {OUT_OF_SCOPE} (not inside the ranges of network Site A)" in job["notes"]


def test_typed_hostname_is_rejected_not_resolved(db_env, db):
    with client_ctx() as client:
        setup_admin(client)
        make_network(db, "10.0.0.0/24", name="Typed")
        r = client.post("/api/web-captures", json={"targets": NAME}, headers=csrf(client))
        assert r.status_code == 422 and "Host names are not accepted" in r.text
        r = client.post("/api/scans", json={"scan_type": "discovery", "targets": NAME}, headers=csrf(client))
        assert r.status_code == 422 and "Host names are not accepted" in r.text
        # Ranges still work (they look like names to a plain host-name pattern)
        r = client.post("/api/scans", json={"scan_type": "discovery", "targets": "10.0.0.1-3"}, headers=csrf(client))
        assert r.status_code == 200, r.text


def test_domain_port_scan_never_targets_an_address_outside_the_ranges(db_env, db):
    from app.core.domains.runner import queue_port_scan

    make_network(db, "10.0.0.0/24", name="Owned")
    scan_id, queued, _ = queue_port_scan(db, [EXTERNAL_IP, DEVICE_IP, OTHER_SITE_IP], "standard",
                                         requested_by="test", criteria="test")
    assert scan_id is not None and queued == [DEVICE_IP]
    scan_id, queued, reason = queue_port_scan(db, [EXTERNAL_IP], "standard", requested_by="test", criteria="test")
    assert scan_id is None and queued == [] and OUT_OF_SCOPE in reason
    assert load_scope(db).allows(DEVICE_IP)


# --- browser ----------------------------------------------------------------------------------

class _Req:
    def __init__(self, url: str, frame, nav: bool = False):
        self.url, self.frame, self._nav, self.headers = url, frame, nav, {}

    def is_navigation_request(self) -> bool:
        return self._nav


class _Route:
    def __init__(self, req: _Req):
        self.request, self.done = req, None

    def abort(self):
        self.done = "abort"

    def continue_(self):
        self.done = "continue"

    def fetch(self, **kw):
        self.done = ("fetch", kw.get("url"), (kw.get("headers") or {}).get("host"))
        return "response"

    def fulfill(self, response):
        pass


def test_foreign_subresource_is_aborted_and_recorded():
    main = object()
    resolve = fake_resolver({NAME: (OTHER_SITE_IP, EXTERNAL_IP)})
    pin = DevicePin(DEVICE_IP, (NAME,), resolve)
    left, blocked = [], []
    handler = make_route_handler(pin, main, left, blocked)

    def run(url, nav=False):
        route = _Route(_Req(url, main, nav))
        handler(route)
        return route.done

    assert run("http://cdn.example.com/app.js") == "abort"           # external script
    assert run(f"http://{OTHER_SITE_IP}/api/data") == "abort"         # another internal server
    assert run(f"http://{DEVICE_IP}:8080/app.js") == "continue"       # the device itself
    assert run(f"https://{NAME}:8443/x.js") == ("fetch", f"https://{DEVICE_IP}:8443/x.js", f"{NAME}:8443")
    assert run("https://www.example.com/", nav=True) == "abort"
    assert blocked == ["cdn.example.com", OTHER_SITE_IP] and left == ["https://www.example.com/"]
    assert resolve.calls == []


def test_uniform_screenshot_is_blank():
    from PIL import Image

    def png(img) -> bytes:
        out = BytesIO()
        img.save(out, format="PNG")
        return out.getvalue()

    white = Image.new("RGB", (64, 64), "white")
    assert is_blank_image(png(white))
    busy = Image.new("RGB", (64, 64), "white")
    for x in range(0, 64, 4):
        for y in range(64):
            busy.putpixel((x, y), (0, 0, 0))
    assert not is_blank_image(png(busy))


# --- API and identity -------------------------------------------------------------------------

def _seed_name_page(db) -> Device:
    net = make_network(db, "10.0.0.0/24", name="Legacy")
    scan(ScriptedScanner([host(DEVICE_IP, [port(8080, "http")], hostname=NAME)]), network_id=net.id)
    dev = db.scalar(select(Device).where(Device.current_ip == DEVICE_IP))
    dport = db.scalar(select(DevicePort).where(DevicePort.device_id == dev.id, DevicePort.port == 8080))
    old = WebCapture(status="completed", targets=DEVICE_IP)
    db.add(old)
    db.flush()
    db.add(WebPage(capture_id=old.id, device_id=dev.id, device_port_id=dport.id, ip=DEVICE_IP, port=8080,
                   scheme="http", host_used=NAME, url=f"http://{NAME}:8080/",
                   final_url=f"http://{NAME}:8080/app", http_status=200, title="Old", captured_by_name=True))
    db.commit()
    return dev


def test_api_returns_ip_endpoint_and_pending_recapture(db_env, db):
    dev = _seed_name_page(db)
    queue_name_recapture(db)
    db.commit()
    with client_ctx() as client:
        setup_admin(client)
        body = client.get(f"/api/devices/{dev.uuid}/web-interfaces").json()
        hosts = client.get("/api/web-hosts").json()["hosts"]
    page = body["pages"][0]
    assert page["endpoint_url"] == f"http://{DEVICE_IP}:8080/"
    assert page["url"] == f"http://{DEVICE_IP}:8080/" and page["final_url"] == f"http://{DEVICE_IP}:8080/app"
    assert page["virtual_host"] == NAME
    assert body["recapture"]["state"] == "pending" and body["recapture"]["capture_id"]
    assert hosts[0]["ip"] == DEVICE_IP and hosts[0]["endpoint_url"] == f"http://{DEVICE_IP}:8080/"
    assert list(hosts[0])[0] == "ip"


def test_same_short_name_in_two_networks_is_not_merged():
    nets = {"10.0.0.5": 1, "10.0.1.5": 2}
    known = SimpleNamespace(id=1, current_ip="10.0.0.5", mac=None, hostname="dev", status="active",
                            last_seen=0, network_id=1)
    seen = HostObservation(ip="10.0.1.5", hostname="dev")
    assert match_hosts([seen], [known], network_of=nets.get) == {"10.0.1.5": None}
    # Same network: a moved device is still recognised by its name
    moved = HostObservation(ip="10.0.0.9", hostname="dev")
    nets["10.0.0.9"] = 1
    assert match_hosts([moved], [known], network_of=nets.get)["10.0.0.9"] is known


def test_pages_of_same_named_devices_in_two_networks_stay_apart(db_env, db):
    """Domain previews match pages by address: a page under the same name at another IP is not joined."""
    from app.api.domains import subdomain_aggregates

    cap = WebCapture(status="completed", targets=DEVICE_IP)
    db.add(cap)
    db.flush()
    db.add(WebPage(capture_id=cap.id, ip=OTHER_SITE_IP, port=443, scheme="https", host_used=NAME,
                   virtual_host=NAME, url=f"https://{OTHER_SITE_IP}/"))
    db.flush()
    row = SimpleNamespace(id=1, name=NAME, ips=[DEVICE_IP], device_id=None)
    aggs, _ = subdomain_aggregates(db, [row])
    assert aggs[1]["has_web_preview"] is False


# --- migration --------------------------------------------------------------------------------

def _migration():
    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0044_web_page_urls_by_ip.py"
    spec = importlib.util.spec_from_file_location("mig_0044", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_rewrites_name_urls_to_ip_and_is_idempotent(db_env, db):
    dev = _seed_name_page(db)
    cap = db.scalar(select(WebCapture))
    db.add(WebPage(capture_id=cap.id, device_id=dev.id, ip=DEVICE_IP, port=443, scheme="https", host_used=NAME,
                   url=f"https://{NAME}/", final_url="https://sso.example.com/login", captured_by_name=True))
    db.add(WebPage(capture_id=cap.id, device_id=dev.id, ip=DEVICE_IP, port=3389, scheme="rdp",
                   host_used=DEVICE_IP, url=f"rdp://{DEVICE_IP}:3389"))
    db.commit()
    rewrite = _migration().rewrite_web_page_urls

    with db.get_bind().begin() as conn:
        assert rewrite(conn) == 2
    with db.get_bind().begin() as conn:
        assert rewrite(conn) == 0  # idempotent
    db.expire_all()
    rows = {p.port: p for p in db.scalars(select(WebPage))}
    assert (rows[8080].url, rows[8080].final_url) == (f"http://{DEVICE_IP}:8080/", f"http://{DEVICE_IP}:8080/app")
    assert rows[8080].virtual_host == NAME and rows[8080].captured_by_name  # still pending recapture
    # A landing page on another server is information only, never the page's address
    assert rows[443].final_url == f"https://{DEVICE_IP}/" and rows[443].redirect_target == "https://sso.example.com/login"
    assert rows[3389].url == f"rdp://{DEVICE_IP}:3389" and rows[3389].virtual_host is None
    assert len(rows) == 3  # nothing deleted
