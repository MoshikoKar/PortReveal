import { useEffect, useRef, useState, type ImgHTMLAttributes, type KeyboardEvent, type ReactNode } from 'react';
import { RtspLivePlayer, liveStreamUrl } from './RtspLivePlayer';
import type { WebPage, WebPageKind } from '../types';
import { fmtTime, relTime } from '../util';
import { observeWhenVisible, pageTitle } from '../webGallery';

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function focusables(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE)).filter((el) => el.getClientRects().length > 0);
}

export const KIND_LABELS: Record<WebPageKind, string> = {
  home: 'Home', login: 'Login', register: 'Register', other: 'Page', stream: 'Stream',
};

export const shotUrl = (p: WebPage) => `/api/web-pages/${p.id}/screenshot`;
/** ~400px WebP of the screenshot, for grids. */
export const thumbUrl = (p: WebPage) => `/api/web-pages/${p.id}/thumbnail`;

/** Screenshot image that turns into a note when the file cannot be loaded - never a broken icon. */
export function ShotImg({ alt, ...rest }: ImgHTMLAttributes<HTMLImageElement> & { src: string }) {
  const [failed, setFailed] = useState(false);
  if (failed) return <span className="shot-missing">Screenshot unavailable</span>;
  return <img alt={alt} {...rest} onError={() => setFailed(true)} />;
}

/**
 * Thumbnail that is requested only once its card comes near the viewport; a pulsing placeholder
 * holds the space until the image has loaded.
 */
export function LazyShot({ src, alt }: { src: string; alt: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const [visible, setVisible] = useState(false);
  const [loaded, setLoaded] = useState(false);
  useEffect(() => (ref.current ? observeWhenVisible(ref.current, () => setVisible(true)) : undefined), []);
  return (
    <span ref={ref} className={`lazy-shot${loaded ? ' loaded' : ''}`}>
      {!loaded && <span className="shot-skeleton" aria-hidden="true" />}
      {visible && (
        <ShotImg src={src} alt={alt} loading="lazy" decoding="async" width={400} height={225}
          onLoad={() => setLoaded(true)} />
      )}
    </span>
  );
}

export const isRtspPage = (p: WebPage) =>
  p.can_live === true || p.scheme === 'rtsp' || p.scheme === 'rtsps';

/** Native RDP / VNC stills from web capture (not HTTP or RTSP). */
export const isDesktopPage = (p: WebPage) => p.scheme === 'rdp' || p.scheme === 'vnc';

/** A screenshot worth showing: captured, and not of an error page (older captures kept those). */
export const isUsefulShot = (p: WebPage) => p.has_screenshot && !p.error_reason;

export function pathOf(url: string | null): string {
  if (!url) return '/';
  try {
    const u = new URL(url);
    return `${u.pathname}${u.search}` || '/';
  } catch {
    return url;
  }
}

function hostOf(url: string | null): string | null {
  if (!url) return null;
  try {
    return new URL(url).host;
  } catch {
    return null;
  }
}

const isDefaultPort = (scheme: string, port: number) =>
  (scheme === 'https' && port === 443) || (scheme === 'http' && port === 80);

/** scheme://ip[:port]/ of the endpoint, from the server's `endpoint_url` (built from IP, port and
 *  scheme). Never a host name: a name may resolve to a different server. */
export function endpointUrl(p: WebPage): string {
  if (p.endpoint_url) return p.endpoint_url;
  const host = p.ip.includes(':') ? `[${p.ip}]` : p.ip;
  return `${p.scheme}://${host}${isDefaultPort(p.scheme, p.port) ? '' : `:${p.port}`}/`;
}

/** `url`'s path and query on the device endpoint: the host part of a stored URL is never used. */
export function onEndpoint(p: WebPage, url: string | null): string {
  return `${endpointUrl(p).replace(/\/$/, '')}${pathOf(url)}`;
}

/** Where "Open live" goes: the page the capture landed on, at the device IP. */
export function liveUrl(p: WebPage): string {
  return onEndpoint(p, p.final_url || p.url);
}

/** "10.0.0.5:8080" - the IP-first label of a page. */
export const pageAddress = (p: WebPage) => `${p.ip.includes(':') ? `[${p.ip}]` : p.ip}:${p.port}`;

/** The same page addressed by its virtual-host name, for copying (opening it uses the reader's DNS). */
export function nameUrl(p: WebPage): string | null {
  if (!p.virtual_host) return null;
  return `${p.scheme}://${p.virtual_host}${isDefaultPort(p.scheme, p.port) ? '' : `:${p.port}`}${pathOf(p.final_url || p.url)}`;
}

/** Secondary action for virtual-host pages: copy the name-based URL (never a link that resolves it). */
export function CopyNameUrl({ p }: { p: WebPage }) {
  const [copied, setCopied] = useState(false);
  const url = nameUrl(p);
  if (!url) return null;
  const copy = () => { void navigator.clipboard?.writeText(url).then(() => setCopied(true), () => setCopied(false)); };
  return (
    <button type="button" className="btn sm ghost" onClick={copy}
      title={`Copy ${url}. Opening it uses your own DNS, which may reach a different server than ${p.ip}.`}>
      {copied ? 'Copied' : 'Copy name URL'}
    </button>
  );
}

/** "name -> addresses" lines for device names that resolve to another server. */
export function elsewhereText(p: WebPage): string | null {
  const e = p.name_elsewhere;
  if (!e || !Object.keys(e).length) return null;
  return Object.entries(e).map(([name, ips]) => `${name} resolves to ${ips.join(', ')}`).join('; ');
}

export function HttpBadge({ status, rtsp, desktop }: { status: number | null; rtsp?: boolean; desktop?: string }) {
  if (desktop) return <span className="badge outline">{desktop.toUpperCase()}</span>;
  if (rtsp) return <span className="badge outline">RTSP</span>;
  if (status == null) return <span className="badge outline">no response</span>;
  // A working page is not "healthy" in security terms: 2xx stays neutral, colour is kept for problems
  const cls = status < 300 ? 'outline' : status < 400 ? 'low' : status === 401 || status === 403 ? 'medium' : 'high';
  return <span className={`badge ${cls}`}>HTTP {status}</span>;
}

/** Why a page has no screenshot, in words. */
export function shotNote(p: WebPage): string {
  if (isDesktopPage(p)) {
    if (p.capture_error === 'freerdp unavailable') return 'freerdp unavailable';
    if (p.capture_error === 'vnc tools unavailable') return 'vnc tools unavailable';
    // NLA/CredSSP: protocol never draws a logon bitmap - Shodan-style still needs non-NLA RDP.
    if (p.capture_error === 'skipped_auth') return 'auth required (no pre-login screen)';
    if (p.screenshot_status === 'failed') return p.capture_error ?? 'Desktop frame failed';
    if (p.screenshot_status === 'skipped') return p.capture_error ?? 'No desktop frame';
    return p.capture_error ?? 'No desktop frame';
  }
  if (isRtspPage(p)) {
    if (p.capture_error === 'ffmpeg unavailable') return 'ffmpeg unavailable at capture time';
    if (p.screenshot_status === 'failed') return p.capture_error ?? 'RTSP frame failed';
    if (p.screenshot_status === 'skipped') return p.capture_error ?? 'No RTSP frame';
    return p.capture_error ?? 'No RTSP frame';
  }
  if (p.external_redirect) return `Redirects to another server${hostOf(p.redirect_target) ? ` (${hostOf(p.redirect_target)})` : ''} - not captured`;
  if (p.http_status != null && p.http_status >= 300 && p.http_status < 400) {
    const t = p.redirect_target ? hostOf(p.redirect_target) ?? pathOf(p.redirect_target) : null;
    return t ? `Redirects to ${t}` : 'Redirect';
  }
  if (p.auth_scheme) return `Login required (${p.auth_scheme} authentication)`;
  if (p.http_status === 401 || p.http_status === 403) return 'Authentication required';
  if (p.error_reason?.startsWith('default server page')) {
    const m = p.error_reason.match(/\(([^)]+)\)/);
    return m ? `${m[1]} default page - no app here` : 'Default server page';
  }
  if (p.capture_error?.startsWith('unavailable: ')) return `Unavailable - ${p.capture_error.slice(13)}`;
  if (p.http_status == null) return 'No response';
  if (p.error_reason === 'blank page') return 'Blank page - nothing shown';
  if (p.error_reason) return 'Error page';
  if (p.capture_error === 'Chromium unavailable') return 'Browser unavailable at capture time';
  if (p.screenshot_status === 'not_requested') return 'Not captured (screenshot limit)';
  if (p.screenshot_status === 'failed') return p.capture_error ?? 'Screenshot failed';
  return p.capture_error ?? 'No screenshot';
}

/** Page flags shown next to the status. */
export function PageFlags({ p }: { p: WebPage }) {
  return (
    <>
      {p.captured_by_name && <span className="badge medium" title="Captured through a host name before captures were pinned to the device IP: this page may belong to another server. A re-capture by IP replaces it.">pending recapture</span>}
      {elsewhereText(p) && <span className="badge outline" title={`${elsewhereText(p)}, not to this device. Captured at the device IP only.`}>name resolves elsewhere</span>}
      {p.external_redirect && <span className="badge medium" title={p.redirect_target ?? undefined}>leaves device</span>}
      {p.tls_verified === false && <span className="badge outline" title="Certificate was not verified">TLS unverified</span>}
      {p.auth_scheme && <span className="badge medium" title="The server asks for credentials (HTTP authentication challenge)">{p.auth_scheme} auth</span>}
    </>
  );
}

export function ShotTile({ p, onOpen }: { p: WebPage; onOpen?: () => void }) {
  const finalPath = pathOf(p.final_url);
  const redirected = p.final_url && p.final_url !== p.url;
  // Same path (e.g. http -> https): only the full address shows what changed
  const fullTarget = finalPath === pathOf(p.url);
  const rtsp = isRtspPage(p);
  const desktop = isDesktopPage(p);
  const title = pageTitle(p.title);
  const alt = `${pageAddress(p)}${title ? ` - ${title}` : ''}`;
  return (
    <article className="shot">
      {isUsefulShot(p) ? (
        <button className="shot-img" onClick={onOpen} title={rtsp ? 'Open stream' : 'Open preview'}>
          {/* width/height only hint the 16:10 tile ratio; CSS sizes the image. */}
          <ShotImg src={shotUrl(p)} alt={alt} loading="lazy" decoding="async" width={320} height={200} />
        </button>
      ) : (
        <div className="shot-img shot-ph"><span>{shotNote(p)}</span></div>
      )}
      <div className="shot-meta">
        <div className="row wrap" style={{ gap: 6 }}>
          <span className="badge accent">{KIND_LABELS[p.kind] ?? p.kind}</span>
          <HttpBadge status={p.http_status} rtsp={rtsp} desktop={desktop ? p.scheme : undefined} />
          <PageFlags p={p} />
        </div>
        <div className="shot-title" title={title ?? undefined}>{title ?? <span className="muted">Untitled</span>}</div>
        <div className="mono small muted shot-path" title={liveUrl(p)}>
          {rtsp || desktop ? liveUrl(p) : <>{pathOf(p.url)}{redirected && <> → {fullTarget ? liveUrl(p) : finalPath}</>}</>}
        </div>
      </div>
    </article>
  );
}

/**
 * Full-size preview with prev/next. `total` counts pages not loaded yet: stepping past the last loaded
 * one calls `onEnd` (load more) instead of wrapping. `side` adds caller content under the badges, and
 * `focusOnClose` names the element to focus on close (default: the one that opened the lightbox).
 */
export function Lightbox({ pages, index, onIndex, onClose, total, onEnd, side, focusOnClose }: {
  pages: WebPage[]; index: number; onIndex: (i: number) => void; onClose: () => void;
  total?: number; onEnd?: () => void; side?: (index: number) => ReactNode;
  focusOnClose?: (index: number) => HTMLElement | null | undefined;
}) {
  const p = pages[index];
  const [showLive, setShowLive] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const count = Math.max(total ?? 0, pages.length);
  const go = (d: number) => {
    if (d > 0 && index === pages.length - 1 && count > pages.length && onEnd) onEnd();
    else onIndex((index + d + pages.length) % pages.length);
  };
  // Latest values for the mount-once effect below
  const latest = useRef({ index, focusOnClose, go });
  latest.current = { index, focusOnClose, go };

  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const el = ref.current;
    if (el && !el.contains(document.activeElement)) el.focus();
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = prev;
      const { focusOnClose: target, index: at } = latest.current;
      const back = target?.(at) ?? opener;
      if (back?.isConnected) back.focus();
    };
  }, []);

  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
      else if (e.key === 'ArrowRight') latest.current.go(1);
      else if (e.key === 'ArrowLeft') latest.current.go(-1);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  useEffect(() => { setShowLive(false); }, [p?.id]);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== 'Tab' || !ref.current) return;
    const items = focusables(ref.current);
    if (!items.length) {
      e.preventDefault();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;
    if (e.shiftKey && (active === first || active === ref.current)) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && active === last) {
      e.preventDefault();
      first.focus();
    }
  };

  if (!p) return null;
  const live = liveUrl(p);
  const rtsp = isRtspPage(p);
  const title = pageTitle(p.title);

  return (
    <div
      className="lightbox"
      role="dialog"
      aria-modal="true"
      aria-label={`${rtsp ? 'Stream' : 'Screenshot'} of ${pageAddress(p)}${title ? `, ${title}` : ''}`}
      tabIndex={-1}
      ref={ref}
      onKeyDown={onKeyDown}
    >
      <div className="lightbox-stage" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
        {rtsp && showLive ? (
          <div className="rtsp-lightbox-feed">
            <RtspLivePlayer
              src={liveStreamUrl(p.id)}
              label={title ?? 'RTSP'}
              posterUrl={p.has_screenshot ? shotUrl(p) : null}
              autoStart
            />
          </div>
        ) : p.has_screenshot ? (
          <ShotImg src={shotUrl(p)} alt={`${pageAddress(p)}${title ? ` - ${title}` : ''}`} decoding="async" />
        ) : (
          <div className="rtsp-ph" style={{ minWidth: 320, minHeight: 200 }}><span>{shotNote(p)}</span></div>
        )}
        {pages.length > 1 && (
          <>
            <button className="lightbox-nav prev" onClick={() => go(-1)} aria-label="Previous" title="Previous">‹</button>
            <button className="lightbox-nav next" onClick={() => go(1)} aria-label="Next" title="Next">›</button>
          </>
        )}
      </div>
      <aside className="lightbox-side">
        <div className="spread">
          <span className="muted small">{index + 1} / {count}</span>
          <button className="btn ghost sm lightbox-close" onClick={onClose} aria-label="Close" title="Close">✕</button>
        </div>
        <h2 style={{ overflowWrap: 'anywhere' }}>{title ?? 'Untitled page'}</h2>
        <div className="row wrap" style={{ gap: 6 }}>
          <span className="badge accent">{KIND_LABELS[p.kind] ?? p.kind}</span>
          <HttpBadge status={p.http_status} rtsp={rtsp} />
          <PageFlags p={p} />
        </div>
        {side?.(index)}
        <dl className="dl compact">
          <dt>Host</dt><dd className="mono">{pageAddress(p)}</dd>
          {p.virtual_host && <><dt>Virtual host</dt><dd className="mono small">{p.virtual_host} <span className="muted">(label; sent as Host header to {p.ip})</span></dd></>}
          {elsewhereText(p) && <><dt>Name</dt><dd className="small">{elsewhereText(p)} - not this device, never captured</dd></>}
          <dt>URL</dt><dd className="mono small">{onEndpoint(p, p.url)}</dd>
          {p.final_url && p.final_url !== p.url && <><dt>Landed on</dt><dd className="mono small">{liveUrl(p)}</dd></>}
          {p.server_header && <><dt>Server</dt><dd>{p.server_header}</dd></>}
          {p.content_type && <><dt>Content type</dt><dd className="small">{p.content_type}</dd></>}
          <dt>Captured</dt><dd>{fmtTime(p.captured_at, true)} <span className="muted">({relTime(p.captured_at)})</span></dd>
        </dl>
        <div className="row wrap">
          {rtsp ? (
            <button className="btn sm primary" onClick={() => setShowLive((v) => !v)}>
              {showLive ? 'Show still' : 'Watch live'}
            </button>
          ) : (
            <a className="btn sm" href={live} target="_blank" rel="noreferrer">Open live site ↗</a>
          )}
          {!rtsp && <CopyNameUrl p={p} />}
          {p.has_screenshot && (
            <a className="btn sm ghost" href={shotUrl(p)} target="_blank" rel="noreferrer">Full-size image</a>
          )}
        </div>
        <div className="muted small lightbox-hint">← → to browse · Esc to close</div>
      </aside>
    </div>
  );
}
