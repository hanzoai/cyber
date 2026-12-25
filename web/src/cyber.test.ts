import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  DEFAULT_IAM_HOST,
  buildCloudDefaultLLMConfig,
  buildCyberHeaders,
  buildIamSignInUrl,
  buildQueryString,
  cyberApi,
  isHanzoCloudHostname,
  isLocalApiBase,
  isLocalHostname,
  requiresAuthForWorkspace,
  resolveApiBase,
  resolveConnectionTarget,
  resolveIamHost,
  supportsOptionalCatalog,
} from './api.ts';
import {
  CYBER_TABS,
  cyberPath,
  formatLabel,
  parseCyberTab,
  severityOrder,
  sortFindingsBySeverity,
  summarizeDoctorStatus,
  verifyQuoteAgainstTraffic,
  type CyberFinding,
  type CyberTrafficRecord,
} from './types.ts';

describe('cyber routing and tab parsing', () => {
  test('parses /cyber, bare paths, and every subtab cleanly', () => {
    assert.equal(parseCyberTab('/cyber'), 'overview');
    assert.equal(parseCyberTab('/cyber/'), 'overview');
    assert.equal(parseCyberTab('/'), 'overview');
    for (const tab of CYBER_TABS) {
      assert.equal(parseCyberTab(cyberPath(tab)), tab);
      assert.equal(parseCyberTab(`/${tab}`), tab);
    }
    assert.equal(parseCyberTab('/cyber', '?tab=approvals'), 'approvals');
    assert.equal(parseCyberTab('/cyber', '?tab=system'), 'system');
    assert.equal(parseCyberTab('/cyber/unknown'), 'overview');
  });

  test('orders severities monotonically from critical to info', () => {
    assert.ok(severityOrder('critical') > severityOrder('high'));
    assert.ok(severityOrder('high') > severityOrder('medium'));
    assert.ok(severityOrder('medium') > severityOrder('low'));
    assert.ok(severityOrder('low') > severityOrder('info'));
  });

  test('formats labels into sentence case cleanly', () => {
    assert.equal(formatLabel('require_approval'), 'Require approval');
    assert.equal(formatLabel('always_allow'), 'Always allow');
    assert.equal(formatLabel('CRITICAL'), 'Critical');
    assert.equal(formatLabel(''), '—');
  });
});

describe('verbatim proof verification and finding sorting', () => {
  const sampleTraffic: CyberTrafficRecord = {
    id: 'tr_1',
    engagementId: 'eng_1',
    method: 'GET',
    url: 'https://enclave.mdtf.test/api/debug',
    host: 'enclave.mdtf.test',
    statusCode: 200,
    requestHeaders: 'GET /api/debug HTTP/1.1\nHost: enclave.mdtf.test',
    requestBody: '',
    responseHeaders: 'HTTP/1.1 200 OK\nX-Debug-Mode: enabled',
    responseBody: '{"role":"operator","build":"enclave-42"}',
    latencyMs: 18,
    createdAt: 1700000000000,
  };

  test('verifies exact verbatim quotes against bound HTTP traffic', () => {
    assert.equal(verifyQuoteAgainstTraffic('"build":"enclave-42"', sampleTraffic), true);
    assert.equal(verifyQuoteAgainstTraffic('X-Debug-Mode: enabled', sampleTraffic), true);
    assert.equal(verifyQuoteAgainstTraffic('"build":"fabricated"', sampleTraffic), false);
    assert.equal(verifyQuoteAgainstTraffic('', sampleTraffic), false);
    assert.equal(verifyQuoteAgainstTraffic('"build":"enclave-42"', null), false);
  });

  test('filters and sorts findings by severity descending', () => {
    const items: CyberFinding[] = [
      {
        id: 'f1',
        engagementId: 'e1',
        title: 'Low info leak',
        severity: 'low',
        category: 'info',
        status: 'open',
        target: 'https://a.test',
        verified: false,
        createdAt: 1,
        updatedAt: 1,
      },
      {
        id: 'f2',
        engagementId: 'e1',
        title: 'Critical auth bypass',
        severity: 'critical',
        category: 'auth',
        status: 'verified',
        target: 'https://a.test',
        verified: true,
        createdAt: 2,
        updatedAt: 2,
      },
      {
        id: 'f3',
        engagementId: 'e1',
        title: 'High SSRF',
        severity: 'high',
        category: 'ssrf',
        status: 'open',
        target: 'https://a.test',
        verified: false,
        createdAt: 3,
        updatedAt: 3,
      },
    ];

    const sorted = sortFindingsBySeverity(items);
    assert.deepEqual(
      sorted.map((f) => f.id),
      ['f2', 'f3', 'f1'],
    );
    const onlyHigh = sortFindingsBySeverity(items, 'high');
    assert.deepEqual(
      onlyHigh.map((f) => f.id),
      ['f3'],
    );
  });
});

describe('API client headers, query serialization, and doctor status', () => {
  test('builds Hanzo IAM bearer + org headers and omits empty values', () => {
    const withAuth = buildCyberHeaders({
      json: true,
      token: 'hz_iam_token_123',
      org: 'hanzo',
    });
    assert.equal(withAuth.Authorization, 'Bearer hz_iam_token_123');
    assert.equal(withAuth['X-Org-Id'], 'hanzo');
    assert.equal(withAuth['Content-Type'], 'application/json');
    assert.equal(withAuth.Accept, 'application/json');

    const localOnly = buildCyberHeaders({ json: false, token: '', org: '' });
    assert.equal(localOnly.Authorization, undefined);
    assert.equal(localOnly['X-Org-Id'], undefined);
    assert.equal(localOnly['Content-Type'], undefined);
  });

  test('normalizes API base URL, IAM issuer host, and query string', () => {
    assert.equal(resolveApiBase('https://api.hanzo.ai///'), 'https://api.hanzo.ai');
    assert.equal(resolveApiBase(''), '');
    assert.equal(DEFAULT_IAM_HOST, 'https://hanzo.ai');
    assert.equal(resolveIamHost(), 'https://hanzo.ai');
    assert.equal(resolveIamHost('https://hanzo.ai///'), 'https://hanzo.ai');
    assert.equal(
      buildQueryString({ engagementId: 'eng_1', severity: '', host: 'a.test' }),
      '?engagementId=eng_1&host=a.test',
    );
    assert.equal(buildQueryString({ engagementId: undefined }), '');
  });

  test('summarizes doctor readiness fail-closed on any failed check', () => {
    assert.deepEqual(
      summarizeDoctorStatus([
        { id: '1', name: 'Go runtime', status: 'pass', detail: 'ok' },
        { id: '2', name: 'IAM token', status: 'warn', detail: 'optional' },
      ]),
      { status: 'ready', passed: 1, warned: 1, failed: 0 },
    );
    assert.deepEqual(
      summarizeDoctorStatus([
        { id: '1', name: 'Go runtime', status: 'pass', detail: 'ok' },
        { id: '2', name: 'Probe binary', status: 'fail', detail: 'missing' },
      ]),
      { status: 'degraded', passed: 1, warned: 0, failed: 1 },
    );
  });
});

describe('connection target detection, auth gating, and 404 prevention', () => {
  test('classifies Hanzo Cloud vs Local enclave accurately', () => {
    assert.equal(isLocalHostname('localhost'), true);
    assert.equal(isLocalHostname('127.0.0.1'), true);
    assert.equal(isLocalHostname('api.hanzo.ai'), false);
    assert.equal(isHanzoCloudHostname('api.hanzo.ai'), true);
    assert.equal(isHanzoCloudHostname('hanzo.ai'), true);
    assert.equal(isHanzoCloudHostname('cyber.hanzo.ai'), true);
    assert.equal(isHanzoCloudHostname('localhost'), false);

    assert.deepEqual(resolveConnectionTarget({ apiBase: 'https://api.hanzo.ai' }), {
      kind: 'cloud',
      label: 'Hanzo Cloud',
    });
    assert.deepEqual(resolveConnectionTarget({ apiBase: 'https://hanzo.ai' }), {
      kind: 'cloud',
      label: 'Hanzo Cloud',
    });
    assert.deepEqual(
      resolveConnectionTarget({
        apiBase: '',
        health: { status: 'ok', backend: 'hanzo-cloud' },
      }),
      {
        kind: 'cloud',
        label: 'Hanzo Cloud',
      },
    );
    assert.deepEqual(
      resolveConnectionTarget({
        apiBase: '',
        windowOrigin: 'https://cyber.hanzo.ai',
      }),
      {
        kind: 'cloud',
        label: 'Hanzo Cloud',
      },
    );
    assert.deepEqual(resolveConnectionTarget({ apiBase: 'http://localhost:8080' }), {
      kind: 'local',
      label: 'Local enclave',
    });
    assert.deepEqual(resolveConnectionTarget({ apiBase: 'http://127.0.0.1:8080' }), {
      kind: 'local',
      label: 'Local enclave',
    });
    assert.deepEqual(
      resolveConnectionTarget({
        apiBase: '',
        windowOrigin: 'http://127.0.0.1:8080',
      }),
      {
        kind: 'local',
        label: 'Local enclave',
      },
    );
    assert.deepEqual(resolveConnectionTarget({ apiBase: 'https://cyber.corp.internal' }), {
      kind: 'remote',
      label: 'cyber.corp.internal',
    });
  });

  test('gates unauthenticated cloud workspace and optional catalog requests cleanly', () => {
    assert.equal(isLocalApiBase('https://api.hanzo.ai'), false);
    assert.equal(isLocalApiBase('http://127.0.0.1:8080'), true);
    assert.equal(isLocalApiBase('', 'https://cyber.hanzo.ai'), false);
    assert.equal(isLocalApiBase('', 'http://localhost:8080'), true);

    // Unauthenticated cloud session gates workspace & optional catalog fetches
    assert.equal(
      requiresAuthForWorkspace({
        apiBase: 'https://api.hanzo.ai',
        token: '',
        health: { status: 'ok', backend: 'hanzo-cloud' },
      }),
      true,
    );
    assert.equal(
      supportsOptionalCatalog({
        apiBase: 'https://api.hanzo.ai',
        token: '',
        health: { status: 'ok', backend: 'hanzo-cloud' },
      }),
      false,
    );

    // Authenticated cloud session allows workspace fetches but skips unmounted local-only catalog endpoints
    assert.equal(
      requiresAuthForWorkspace({
        apiBase: 'https://api.hanzo.ai',
        token: 'hz_token',
        health: { status: 'ok', backend: 'hanzo-cloud' },
      }),
      false,
    );
    assert.equal(
      supportsOptionalCatalog({
        apiBase: 'https://api.hanzo.ai',
        token: 'hz_token',
        health: { status: 'ok', backend: 'hanzo-cloud' },
      }),
      false,
    );

    // Local standalone enclave allows both without a bearer token
    assert.equal(
      requiresAuthForWorkspace({
        apiBase: 'http://127.0.0.1:8080',
        token: '',
        health: { status: 'ok', backend: 'go-zap-zip', mode: 'standalone' },
      }),
      false,
    );
    assert.equal(
      supportsOptionalCatalog({
        apiBase: 'http://127.0.0.1:8080',
        token: '',
        health: { status: 'ok', backend: 'go-zap-zip', mode: 'standalone' },
      }),
      true,
    );
  });

  test('builds Hanzo IAM sign-in URL using sole issuer https://hanzo.ai and cloud LLM defaults', () => {
    assert.equal(
      buildIamSignInUrl({ redirectUrl: 'https://cyber.hanzo.ai/cyber' }),
      'https://hanzo.ai/login?redirect=https%3A%2F%2Fcyber.hanzo.ai%2Fcyber',
    );
    assert.equal(buildIamSignInUrl({ redirectUrl: '' }), 'https://hanzo.ai/login');
    const cloudLlm = buildCloudDefaultLLMConfig('https://api.hanzo.ai/');
    assert.equal(cloudLlm.provider, 'hanzo_cloud');
    assert.equal(cloudLlm.baseUrl, 'https://api.hanzo.ai/v1');
    assert.equal(cloudLlm.model, 'enso-auto');
    assert.equal(cloudLlm.ready, true);
  });

  test('doctor() skips /tools on hanzo-cloud so initial boot emits zero 404s', async () => {
    const requested: string[] = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request) => {
      requested.push(String(input));
      return new Response(JSON.stringify({ status: 'ok', backend: 'hanzo-cloud' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    try {
      const rep = await cyberApi.doctor({
        health: { status: 'ok', backend: 'hanzo-cloud', flag: 'beta.cyber' },
      });
      assert.deepEqual(requested, []);
      assert.equal(rep.status, 'ready');
      assert.equal(rep.runtime, 'hanzo-cloud');
      assert.equal(rep.mcpToolCount, 0);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe('favicon assets and static HTML wiring', () => {
  test('ships valid favicon.svg and multi-size favicon.ico wired in index.html and build.ts', async () => {
    const { readFileSync, existsSync } = await import('node:fs');
    const { resolve } = await import('node:path');
    const { renderHtml } = await import('../scripts/build.ts');

    const webRoot = resolve(import.meta.dirname, '..');
    const svgPath = resolve(webRoot, 'public/favicon.svg');
    const icoPath = resolve(webRoot, 'public/favicon.ico');
    assert.equal(existsSync(svgPath), true, 'web/public/favicon.svg must exist');
    assert.equal(existsSync(icoPath), true, 'web/public/favicon.ico must exist');

    const svg = readFileSync(svgPath, 'utf8');
    assert.ok(svg.includes('<svg') && svg.includes('#000000') && svg.includes('#FFFFFF'));

    const ico = readFileSync(icoPath);
    // Standard ICO header: reserved=0, type=1 (icon), count>=2 (16x16 and 32x32)
    assert.equal(ico.readUInt16LE(0), 0);
    assert.equal(ico.readUInt16LE(2), 1);
    assert.ok(ico.readUInt16LE(4) >= 2);

    const indexHtml = readFileSync(resolve(webRoot, 'index.html'), 'utf8');
    const builtHtml = renderHtml({ jsEntry: '/assets/main.js', cssEntries: ['/assets/main.css'] });
    for (const html of [indexHtml, builtHtml]) {
      assert.ok(html.includes('<link rel="icon" type="image/svg+xml" href="/favicon.svg" />'));
      assert.ok(html.includes('<link rel="icon" href="/favicon.ico" sizes="any" />'));
    }
  });
});
