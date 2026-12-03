"""Stored web page URLs name the device IP; the host name moves to ``virtual_host``.

Pages captured through a host name (before 0043) still hold name-based ``url`` / ``final_url``, which
the UI used for "Open live" and titles: a name that may resolve to another server. Their URLs are
rewritten to the device IP, keeping scheme, port, path and query, and the name is kept in the new
``virtual_host`` column. A ``final_url`` on some other host (not the device, not its name) is moved to
``redirect_target`` as information and replaced by the IP URL. Nothing is deleted; ``captured_by_name``
stays set so the pages read "pending recapture" until the device is captured again by IP.

Idempotent: a second run finds no URL whose host differs from the row's IP.

Revision ID: 0044
Revises: 0043
Create Date: 2026-12-03 18:00:00.000000
"""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

import sqlalchemy as sa
from alembic import op

revision = "0044"
down_revision = "0043"
branch_labels = None
depends_on = None


def _host(url: str | None) -> str:
    try:
        return (urlsplit(url or "").hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _with_host(url: str, ip: str) -> str:
    u = urlsplit(url)
    host = f"[{ip}]" if ":" in ip else ip
    try:
        port = u.port
    except ValueError:
        port = None
    return urlunsplit((u.scheme, host + (f":{port}" if port else ""), u.path or "/", u.query, u.fragment))


def rewrite_web_page_urls(conn) -> int:
    """Rewrite name-based page URLs to the device IP. Returns the number of rows changed.

    RDP/VNC rows always used the IP; only HTTP(S) and RTSP rows can hold a name."""
    rows = conn.execute(sa.text(
        "SELECT id, ip, host_used, url, final_url, redirect_target, virtual_host FROM web_pages "
        "WHERE scheme IN ('http', 'https', 'rtsp', 'rtsps')"
    )).mappings().all()
    changed = 0
    for r in rows:
        ip = (r["ip"] or "").lower()
        url_host = _host(r["url"])
        if not ip or not r["url"] or url_host in ("", ip):
            continue
        name = r["virtual_host"] or (r["host_used"] if (r["host_used"] or "").lower() != ip else None) or url_host
        new_url = _with_host(r["url"], r["ip"])
        final, redirect = r["final_url"], r["redirect_target"]
        final_host = _host(final)
        if final and final_host in (url_host, (name or "").lower()):
            final = _with_host(final, r["ip"])
        elif final and final_host != ip:
            redirect = redirect or final  # another server: information only, never a link target
            final = new_url
        conn.execute(sa.text(
            "UPDATE web_pages SET url = :url, final_url = :final, redirect_target = :redirect, "
            "virtual_host = :name WHERE id = :id"
        ), {"url": new_url, "final": final, "redirect": redirect, "name": (name or None) and name[:255],
            "id": r["id"]})
        changed += 1
    return changed


def upgrade() -> None:
    with op.batch_alter_table("web_pages", schema=None) as batch_op:
        batch_op.add_column(sa.Column("virtual_host", sa.String(255), nullable=True))
    rewrite_web_page_urls(op.get_bind())


def downgrade() -> None:
    # URLs stay IP-based (the original name is lost with the column); nothing else depends on it.
    with op.batch_alter_table("web_pages", schema=None) as batch_op:
        batch_op.drop_column("virtual_host")
