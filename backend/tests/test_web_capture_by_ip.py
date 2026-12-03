"""Web Capture always connects to the device IP; host names are labels (+ Host header / TLS SNI)."""
from __future__ import annotations

import time

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.web_capture.auto import NAME_RECAPTURE_BY, queue_name_recapture
from app.core.web_capture.runner import _probe_http_endpoint
from app.core.web_capture.screenshot import resolver_rules
from app.core.web_capture.target import DevicePin, build_url, device_names, replace_host
from app.main import app
from app.models import WEB_CAPTURE_QUEUED, Device, DevicePort, WebCapture, WebPage
from app.settings_store import WebCaptureSettings, put_section
from tests.helpers import ScriptedScanner, host, make_network, port, scan
from tests.test_api import csrf, setup_admin

DEVICE_IP = "10.0.0.41"
NAME = "host1.site-b.example"
OTHER_IP = "192.0.2.10"  # where the name resolves: another server, never contacted

APP_HTML = "<html><head><title>Device console</title></head><body>Device console</body></html>"
DEFAULT_HTML = "<html><head><title>Welcome to nginx!</title></head><body>Welcome to nginx!</body></html>"


def fake_resolver(table: dict[str, tuple[str, ...]]):
    calls: list[str] = []

    def resolve(name: str) -> tuple[str, ...]:
        calls.append(name)
        return table.get(name, ())

    resolve.calls = calls
    return resolve


@pytest.fixture
def http_log(monkeypatch):
    """Route every httpx.Client the probe opens through ``handler``; log what was connected to."""
    state: dict = {"handler": None, "requests": []}
    real_client = httpx.Client

    def record(req: httpx.Request) -> httpx.Response:
        state["requests"].append({
            "connect": req.url.host,
            "host_header": req.headers.get("host"),
            "sni": req.extensions.get("sni_hostname"),
            "path": req.url.path,
        })
        return state["handler"](req)

    monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(record), **kw))
    return state


def _probe(ep: dict, resolve):
    cfg = WebCaptureSettings(max_candidate_probes=1, max_discovery_paths=0)
    return _probe_http_endpoint(ep, cfg, mock=False, app_paths=[], deadline=time.monotonic() + 60,
                                stop=lambda: False, resolve=resolve)


def _ep(scheme="http", port_no=8080, names=(NAME,)) -> dict:
    return {"ip": DEVICE_IP, "port": port_no, "scheme": scheme, "names": list(names)}


def _html(text: str, status: int = 200, **headers) -> httpx.Response:
    return httpx.Response(status, headers={"content-type": "text/html", **headers}, text=text)


def test_fqdn_resolving_elsewhere_does_not_change_connection_target(http_log):
    resolve = fake_resolver({NAME: (OTHER_IP,)})
    http_log["handler"] = lambda req: _html(APP_HTML)

    probe, err, expired = _probe(_ep(), resolve)

    assert probe is not None and err is None and not expired
    assert http_log["requests"], "the device was probed"
    assert {r["connect"] for r in http_log["requests"]} == {DEVICE_IP}
    assert OTHER_IP not in str(http_log["requests"])
    assert probe.host_used == DEVICE_IP
    assert all(p.url.startswith(f"http://{DEVICE_IP}:8080/") for p in probe.pages)
    assert all((p.final_url or "").startswith(f"http://{DEVICE_IP}:8080/") for p in probe.pages)


def test_virtual_host_is_only_a_header_never_the_connection(http_log):
    """The IP serves a default page; the app sits on the name's virtual host - still reached at the IP."""
    resolve = fake_resolver({NAME: (OTHER_IP,)})
    http_log["handler"] = lambda req: _html(APP_HTML if req.headers["host"] == f"{NAME}:8443" else DEFAULT_HTML)

    probe, _, _ = _probe(_ep(scheme="https", port_no=8443), resolve)

    assert {r["connect"] for r in http_log["requests"]} == {DEVICE_IP}
    named = [r for r in http_log["requests"] if r["host_header"] == f"{NAME}:8443"]
    assert named and all(r["sni"] == NAME for r in named)
    assert probe.host_used == NAME  # display label of the virtual host
    home = probe.pages[0]
    assert home.title == "Device console" and home.vhost == NAME
    assert home.url == f"https://{DEVICE_IP}:8443/"
    assert home.tls_verified is False  # cert mismatch never hides the page; still flagged


def test_redirect_to_another_server_is_recorded_not_followed(http_log):
    resolve = fake_resolver({"portal.example.com": ("192.0.2.20",)})

    def handler(req: httpx.Request) -> httpx.Response:
        return _html("", 302, location="https://portal.example.com/login")

    http_log["handler"] = handler
    probe, _, _ = _probe(_ep(names=()), resolve)

    home = probe.pages[0]
    assert home.external_redirect is True
    assert home.redirect_target == "https://portal.example.com/login"
    assert home.final_url == f"http://{DEVICE_IP}:8080/"
    assert {r["connect"] for r in http_log["requests"]} == {DEVICE_IP}


def test_redirect_to_own_name_is_followed_on_the_device_ip(http_log):
    """http://IP/ -> http://NAME/app: the device's own name, so the hop stays on the IP (Host = name)."""
    resolve = fake_resolver({NAME: (OTHER_IP,)})

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return _html("", 302, location=f"http://{NAME}:8080/app")
        return _html(APP_HTML)

    http_log["handler"] = handler
    probe, _, _ = _probe(_ep(), resolve)

    home = probe.pages[0]
    assert not home.external_redirect
    assert home.final_url == f"http://{DEVICE_IP}:8080/app"
    assert home.redirect_target == f"http://{NAME}:8080/app"  # kept as information
    assert {r["connect"] for r in http_log["requests"]} == {DEVICE_IP}
    hop = next(r for r in http_log["requests"] if r["path"] == "/app")
    assert hop["host_header"] == f"{NAME}:8080"


def test_redirect_to_unknown_name_followed_only_when_it_resolves_to_the_device():
    same = DevicePin(DEVICE_IP, (), fake_resolver({"alias.site-b.example": (DEVICE_IP,)}))
    assert same.owns("http://alias.site-b.example/")
    elsewhere = DevicePin(DEVICE_IP, (), fake_resolver({"alias.site-b.example": (DEVICE_IP, OTHER_IP)}))
    assert not elsewhere.owns("http://alias.site-b.example/")  # split answer: may land on another server
    assert not same.owns("http://unresolvable.example/")
    assert not same.owns(f"http://{OTHER_IP}/")
    assert not same.owns(f"ftp://{DEVICE_IP}/")


def test_pin_rewrites_to_ip_and_reports_names_resolving_elsewhere():
    pin = DevicePin(DEVICE_IP, (NAME, "host2.example.com"),
                    fake_resolver({NAME: (OTHER_IP,), "host2.example.com": (DEVICE_IP,)}))
    assert pin.connect(f"https://{NAME}:8443/x?y=1") == (f"https://{DEVICE_IP}:8443/x?y=1", NAME)
    assert pin.connect(f"http://{DEVICE_IP}/") == (f"http://{DEVICE_IP}/", None)
    assert pin.host_header(f"https://{NAME}:8443/") == f"{NAME}:8443"
    assert pin.elsewhere() == {NAME: [OTHER_IP]}
    assert build_url("https", DEVICE_IP, 443) == f"https://{DEVICE_IP}/"
    assert build_url("http", "fd00::5", 8080) == "http://[fd00::5]:8080/"
    assert replace_host(f"rtsp://{NAME}:8554/stream1", DEVICE_IP) == f"rtsp://{DEVICE_IP}:8554/stream1"
    assert device_names(DEVICE_IP, f"{NAME.upper()}.", DEVICE_IP, "10.0.0.42", None, NAME) == (NAME,)


def test_browser_resolver_rules_pin_names_to_the_device():
    pin = DevicePin(DEVICE_IP, (NAME, "bad name,MAP * 192.0.2.1"))
    assert resolver_rules(pin) == f"MAP {NAME} {DEVICE_IP}"  # an unsafe inventory name is never passed on
    assert resolver_rules(DevicePin(DEVICE_IP)) is None


@pytest.fixture
def client(db_env):
    from app.api.auth import limiter

    limiter.reset()
    with TestClient(app) as c:
        yield c


def test_capture_of_named_device_stores_ip_endpoint(client, db):
    setup_admin(client)
    net = make_network(db, "10.0.0.0/24", name="ByIp")
    scan(ScriptedScanner([host(DEVICE_IP, [port(8080, "http")], hostname=NAME)]), network_id=net.id)
    dev = db.scalar(select(Device).where(Device.current_ip == DEVICE_IP))
    put_section(db, WebCaptureSettings(auto_after_scan=False))
    db.commit()

    r = client.post("/api/web-captures", json={"device_uuids": [dev.uuid]}, headers=csrf(client))
    assert r.status_code == 200, r.text
    pages = client.get(f"/api/devices/{dev.uuid}/web-interfaces").json()["pages"]
    assert pages
    for p in pages:
        assert (p["ip"], p["port"], p["host_used"]) == (DEVICE_IP, 8080, DEVICE_IP)
        assert p["url"].startswith(f"http://{DEVICE_IP}:8080/")
        assert p["captured_by_name"] is False and p["name_elsewhere"] is None


def test_pages_captured_by_name_are_flagged_and_recaptured_once(db):
    net = make_network(db, "10.0.0.0/24", name="Legacy")
    scan(ScriptedScanner([host(DEVICE_IP, [port(8080, "http")], hostname=NAME)]), network_id=net.id)
    dev = db.scalar(select(Device).where(Device.current_ip == DEVICE_IP))
    dport = db.scalar(select(DevicePort).where(DevicePort.device_id == dev.id, DevicePort.port == 8080))
    old = WebCapture(status="completed", targets=DEVICE_IP)
    db.add(old)
    db.flush()
    db.add(WebPage(capture_id=old.id, device_id=dev.id, device_port_id=dport.id, ip=DEVICE_IP, port=8080,
                   scheme="http", host_used=NAME, url=f"http://{NAME}:8080/", captured_by_name=True))
    db.commit()

    job_id = queue_name_recapture(db)
    db.commit()
    job = db.get(WebCapture, job_id)
    assert (job.status, job.requested_by, job.targets) == (WEB_CAPTURE_QUEUED, NAME_RECAPTURE_BY, DEVICE_IP)
    assert queue_name_recapture(db) is None  # idempotent while the job waits
    # The old page is kept, flagged - never deleted silently.
    assert db.scalar(select(WebPage).where(WebPage.captured_by_name.is_(True))) is not None


def test_page_under_a_name_is_not_attributed_to_a_subdomain_elsewhere(db):
    """A device page labelled with a name never shows up for that name when it resolves to another server."""
    from types import SimpleNamespace

    from app.api.domains import subdomain_aggregates

    cap = WebCapture(status="completed", targets=DEVICE_IP)
    db.add(cap)
    db.flush()
    db.add(WebPage(capture_id=cap.id, ip=DEVICE_IP, port=443, scheme="https", host_used=NAME,
                   url=f"https://{DEVICE_IP}/"))
    db.flush()
    elsewhere = SimpleNamespace(id=1, name=NAME, ips=[OTHER_IP], device_id=None)
    here = SimpleNamespace(id=2, name=NAME, ips=[DEVICE_IP], device_id=None)
    aggs, _ = subdomain_aggregates(db, [elsewhere, here])
    assert aggs[1]["has_web_preview"] is False
    assert aggs[2]["has_web_preview"] is True
