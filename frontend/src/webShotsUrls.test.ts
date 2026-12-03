import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { Lightbox, endpointUrl, liveUrl, nameUrl, pageAddress } from './components/WebShots';
import type { WebPage } from './types';

const page = (over: Partial<WebPage> = {}): WebPage => ({
  id: 1, uuid: 'u', capture_id: 1, device_uuid: null, ip: '10.0.0.41', port: 8080, scheme: 'http',
  endpoint_url: 'http://10.0.0.41:8080/', virtual_host: 'host1.site-b.example', host_used: 'host1.site-b.example',
  kind: 'home', url: 'http://10.0.0.41:8080/', final_url: 'http://10.0.0.41:8080/app?x=1', redirect_target: null,
  external_redirect: false, http_status: 200, title: 'Device console', content_type: null, server_header: null,
  tls_verified: null, screenshot_status: 'captured', has_screenshot: true, error_reason: null, capture_error: null,
  captured_at: '2026-12-03T10:00:00Z', ...over,
});

describe('web page addresses are IP-first', () => {
  it('links go to the endpoint IP, keeping only the path of the stored URL', () => {
    expect(endpointUrl(page())).toBe('http://10.0.0.41:8080/');
    expect(liveUrl(page())).toBe('http://10.0.0.41:8080/app?x=1');
    // An older row that still names a host: the host part is never used
    expect(liveUrl(page({ final_url: 'http://host1.site-b.example:8080/login' }))).toBe('http://10.0.0.41:8080/login');
    expect(pageAddress(page())).toBe('10.0.0.41:8080');
  });

  it('the name is only a copyable secondary URL', () => {
    expect(nameUrl(page())).toBe('http://host1.site-b.example:8080/app?x=1');
    expect(nameUrl(page({ virtual_host: null }))).toBeNull();
  });

  it('lightbox title, alt text and "Open live site" use the IP', () => {
    const html = renderToStaticMarkup(createElement(Lightbox, {
      pages: [page()], index: 0, onIndex: () => {}, onClose: () => {},
    }));
    expect(html).toContain('aria-label="Screenshot of 10.0.0.41:8080, Device console"');
    expect(html).toContain('alt="10.0.0.41:8080 - Device console"');
    expect(html).toContain('href="http://10.0.0.41:8080/app?x=1"');
    expect(html).not.toMatch(/href="https?:\/\/host1\.site-b\.example/);
    expect(html).toContain('Copy name URL');
  });
});
