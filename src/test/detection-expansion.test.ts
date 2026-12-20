import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { classifyLookalike, huntDnsLookalike, huntAuthSpray, huntCloudControl, huntImpossibleTravel, huntTlsWeak, huntTlsNonStdPort, weakTlsVersionScore, huntHttpNonStdPort, huntHttpEncodedUri, encodedUriSegments } from '../hunts.js';
import { openDb, createDataset } from '../store.js';
import { insertEvent } from './evals/fixtures.js';

function withTempDb(fn: (db: DatabaseSync, ds: number) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'th-expansion-'));
  const db = openDb(join(dir, 'test.db'));
  try {
    fn(db, createDataset(db, 't1', 'events1', 'events').id);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

test('dns lookalike: classifies homoglyph, punycode, typosquat and combosquat, ignores real and unrelated domains', () => {
  assert.deepEqual(classifyLookalike('paypa1.com'), { brand: 'paypal', kind: 'homoglyph' });
  assert.deepEqual(classifyLookalike('xn--micrsoft-qbh.com'), { brand: 'microsoft', kind: 'punycode' });
  assert.deepEqual(classifyLookalike('microsft.com'), { brand: 'microsoft', kind: 'typosquat' });
  assert.deepEqual(classifyLookalike('paypal-secure.com'), { brand: 'paypal', kind: 'combosquat' });
  assert.equal(classifyLookalike('paypal.com'), null);
  assert.equal(classifyLookalike('microsoft.com'), null);
  assert.equal(classifyLookalike('google-analytics.com'), null);
  assert.equal(classifyLookalike('example.com'), null);
});

test('dns lookalike: aggregates lookups and sources per base domain', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '10.0.0.5', dst_host: 'login.paypa1.com', qtype: 'A', rcode: 'NOERROR' });
    insertEvent(db, ds, { ts: 2, src_ip: '10.0.0.5', dst_host: 'paypa1.com', qtype: 'A', rcode: 'NOERROR' });
    insertEvent(db, ds, { ts: 3, src_ip: '10.0.0.6', dst_host: 'paypa1.com', qtype: 'A', rcode: 'NOERROR' });
    insertEvent(db, ds, { ts: 4, src_ip: '10.0.0.5', dst_host: 'paypal.com', qtype: 'A', rcode: 'NOERROR' });
    const f = huntDnsLookalike(db, ds);
    assert.equal(f.length, 1);
    assert.equal(f[0]?.domain, 'paypa1.com');
    assert.equal(f[0]?.brand, 'paypal');
    assert.equal(f[0]?.queries, 3);
    assert.equal(f[0]?.sources, 2);
    assert.equal(f[0]?.sampleSrc, '10.0.0.5');
    assert.equal(f[0]?.score, 85);
  });
});

test('identity spray: flags many failed accounts from one source, not shared sources or narrow retries', () => {
  withTempDb((db, ds) => {
    for (let u = 1; u <= 8; u++) {
      for (let n = 0; n < 2; n++) {
        insertEvent(db, ds, {
          ts: 100 + u * 10 + n,
          src_ip: '203.0.113.66',
          raw_line: JSON.stringify({ userPrincipalName: `user${u}@example.com`, ipAddress: '203.0.113.66', status: { errorCode: 50126 } }),
        });
      }
    }
    insertEvent(db, ds, { ts: 300, src_ip: '203.0.113.66', raw_line: JSON.stringify({ Operation: 'UserLoginFailed', UserId: 'user9@example.com', ClientIP: '203.0.113.66' }) });
    // shared source: mostly successful sign-ins with one user retrying twice
    for (let u = 1; u <= 6; u++) {
      insertEvent(db, ds, { ts: 400 + u, src_ip: '198.51.100.10', raw_line: JSON.stringify({ userPrincipalName: `staff${u}@example.com`, ipAddress: '198.51.100.10', status: { errorCode: 0 } }) });
    }
    insertEvent(db, ds, { ts: 500, src_ip: '198.51.100.10', raw_line: JSON.stringify({ Operation: 'UserLoginFailed', UserId: 'staff1@example.com', ClientIP: '198.51.100.10' }) });
    // narrow spray: 4 accounts is below the distinct-user floor
    for (let u = 1; u <= 4; u++) {
      for (let n = 0; n < 4; n++) {
        insertEvent(db, ds, { ts: 600 + u * 10 + n, src_ip: '198.51.100.20', raw_line: JSON.stringify({ userPrincipalName: `narrow${u}@example.com`, ipAddress: '198.51.100.20', status: { errorCode: 50126 } }) });
      }
    }
    const f = huntAuthSpray(db, ds);
    assert.equal(f.length, 1);
    assert.equal(f[0]?.src_ip, '203.0.113.66');
    assert.equal(f[0]?.failures, 17);
    assert.equal(f[0]?.successes, 0);
    assert.equal(f[0]?.distinctUsers, 9);
    assert.deepEqual(f[0]?.sampleUsers, ['user1@example.com', 'user2@example.com', 'user3@example.com']);
  });
});

test('impossible travel: flags fast cross-country success from one account, ignores same-country, failed and slow hops', () => {
  withTempDb((db, ds) => {
    const sign = (ts: number, user: string, country: string, city: string, lat: number, lon: number, code = 0) =>
      insertEvent(db, ds, {
        ts,
        src_ip: '203.0.113.70',
        raw_line: JSON.stringify({
          userPrincipalName: user,
          ipAddress: '203.0.113.70',
          status: { errorCode: code },
          location: { countryOrRegion: country, city, geoCoordinates: { latitude: lat, longitude: lon } },
        }),
      });
    // jsmith: New York then London 1h apart (~5570 km, ~5570 km/h)
    sign(1_000_000, 'jsmith@example.com', 'US', 'New York', 40.71, -74.0);
    sign(1_000_000 + 3600_000, 'jsmith@example.com', 'GB', 'London', 51.5, -0.12);
    // benign: same country in a different city, plus a failed foreign attempt
    sign(1_000_000, 'benign@example.com', 'US', 'New York', 40.71, -74.0);
    sign(1_000_000 + 3600_000, 'benign@example.com', 'US', 'Boston', 42.36, -71.06);
    sign(1_000_000 + 7200_000, 'benign@example.com', 'FR', 'Paris', 48.85, 2.35, 50126);
    // slow hop: London to Paris 3h apart, ~340 km -> below the distance floor
    sign(1_000_000, 'slow@example.com', 'GB', 'London', 51.5, -0.12);
    sign(1_000_000 + 3 * 3600_000, 'slow@example.com', 'FR', 'Paris', 48.85, 2.35);
    const f = huntImpossibleTravel(db, ds);
    assert.equal(f.length, 1);
    assert.equal(f[0]?.user, 'jsmith@example.com');
    assert.equal(f[0]?.fromCountry, 'US');
    assert.equal(f[0]?.toCountry, 'GB');
    assert.ok((f[0]?.speedKmh ?? 0) > 5000);
    assert.ok((f[0]?.distanceKm ?? 0) > 5000);
  });
});

test('cloud control: flags root, audit tamper, identity change and public exposure; ignores failed and routine calls', () => {
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '203.0.113.50', raw_line: JSON.stringify({ eventName: 'ConsoleLogin', userIdentity: { type: 'Root', arn: 'arn:aws:iam::123456789012:root' }, responseElements: { ConsoleLogin: 'Success' } }) });
    insertEvent(db, ds, { ts: 2, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'StopLogging', userIdentity: { type: 'IAMUser', userName: 'jsmith' } }) });
    insertEvent(db, ds, { ts: 3, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'StopLogging', userIdentity: { type: 'IAMUser', userName: 'jsmith' } }) });
    insertEvent(db, ds, { ts: 4, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'CreateAccessKey', userIdentity: { type: 'IAMUser', userName: 'jsmith' } }) });
    insertEvent(db, ds, { ts: 5, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'PutBucketPolicy', userIdentity: { type: 'IAMUser', userName: 'jsmith' }, requestParameters: { bucketPolicy: { Statement: [{ Principal: '*', Action: 's3:GetObject' }] } } }) });
    insertEvent(db, ds, { ts: 6, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'AuthorizeSecurityGroupIngress', userIdentity: { type: 'IAMUser', userName: 'jsmith' }, requestParameters: { ipPermissions: { items: [{ ipRanges: { items: [{ cidrIp: '0.0.0.0/0' }] }, fromPort: 22 }] } } }) });
    insertEvent(db, ds, { ts: 7, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'SetIamPolicy', userIdentity: { type: 'IAMUser', userName: 'jsmith' }, request: { policy: { bindings: [{ members: ['allUsers'] }] } } }) });
    // ignored: failed call, private ingress, routine read, sign-in log with no risky action
    insertEvent(db, ds, { ts: 8, src_ip: '198.51.100.8', raw_line: JSON.stringify({ eventName: 'StopLogging', userIdentity: { type: 'IAMUser', userName: 'failed-operator' }, errorCode: 'AccessDenied' }) });
    insertEvent(db, ds, { ts: 9, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'AuthorizeSecurityGroupIngress', userIdentity: { type: 'IAMUser', userName: 'jsmith' }, requestParameters: { ipPermissions: { items: [{ ipRanges: { items: [{ cidrIp: '10.0.0.0/8' }] } }] } } }) });
    insertEvent(db, ds, { ts: 10, src_ip: '198.51.100.4', raw_line: JSON.stringify({ eventName: 'GetObject', userIdentity: { type: 'IAMUser', userName: 'jsmith' } }) });
    insertEvent(db, ds, { ts: 11, src_ip: '198.51.100.4', raw_line: JSON.stringify({ userPrincipalName: 'jsmith@example.com', status: { errorCode: 0 } }) });
    const f = huntCloudControl(db, ds, { limit: 20 });
    const byKey = new Map(f.map((x) => [`${x.category}:${x.action}`, x]));
    assert.equal(byKey.get('root-activity:ConsoleLogin')?.actor, 'root');
    assert.equal(byKey.get('audit-tamper:StopLogging')?.count, 2);
    assert.equal(byKey.get('audit-tamper:StopLogging')?.score, 90);
    assert.ok(byKey.get('identity-change:CreateAccessKey'));
    assert.ok(byKey.get('public-exposure:PutBucketPolicy')?.detail.includes('wildcard principal'));
    assert.ok(byKey.get('public-exposure:AuthorizeSecurityGroupIngress')?.detail.includes('0.0.0.0/0'));
    assert.ok(byKey.get('public-exposure:SetIamPolicy')?.detail.includes('AllUsers'));
    assert.equal(f.length, 6);
    assert.ok(!f.some((x) => JSON.stringify(x).includes('failed-operator')));
    assert.ok(!f.some((x) => x.action === 'GetObject'));
    assert.ok(!f.some((x) => x.detail.includes('10.0.0.0/8')));
  });
});

test('weak TLS: flags external legacy protocol and self-signed certs, ignores current TLS and internal endpoints', () => {
  assert.equal(weakTlsVersionScore('SSLv3'), 85);
  assert.equal(weakTlsVersionScore('TLSv10'), 78);
  assert.equal(weakTlsVersionScore('TLS 1.1'), 70);
  assert.equal(weakTlsVersionScore('TLSv13'), null);
  assert.equal(weakTlsVersionScore('TLSv12'), null);
  withTempDb((db, ds) => {
    insertEvent(db, ds, { ts: 1, src_ip: '10.0.0.5', dst_ip: '203.0.113.77', dst_port: 443, proto: 'tls', dst_host: 'Legacy.Example', tls_version: 'TLSv10', tls_cert_subject: 'CN=legacy.example', tls_cert_issuer: 'CN=legacy.example' });
    insertEvent(db, ds, { ts: 2, src_ip: '10.0.0.5', dst_ip: '203.0.113.77', dst_port: 443, proto: 'tls', dst_host: 'legacy.example', tls_version: 'TLSv10', tls_cert_subject: 'CN=legacy.example', tls_cert_issuer: 'CN=legacy.example' });
    insertEvent(db, ds, { ts: 3, src_ip: '10.0.0.5', dst_ip: '203.0.113.88', dst_port: 443, proto: 'tls', dst_host: 'good.example', tls_version: 'TLSv13', tls_cert_subject: 'CN=good.example', tls_cert_issuer: 'CN=Example CA' });
    insertEvent(db, ds, { ts: 4, src_ip: '10.0.0.6', dst_ip: '10.0.0.9', dst_port: 8443, proto: 'tls', tls_version: 'TLSv10', tls_cert_subject: 'CN=internal', tls_cert_issuer: 'CN=internal' });
    insertEvent(db, ds, { ts: 5, src_ip: '10.0.0.5', dst_ip: '203.0.113.89', dst_port: 443, proto: 'tls', tls_version: 'TLSv12', tls_cert_subject: 'CN=self.example', tls_cert_issuer: 'CN=self.example' });
    const f = huntTlsWeak(db, ds);
    assert.equal(f.length, 2);
    const legacy = f.find((x) => x.dst_ip === '203.0.113.77');
    assert.equal(legacy?.sessions, 2);
    assert.equal(legacy?.selfSigned, true);
    assert.deepEqual(legacy?.weakVersions, ['TLSv10']);
    assert.equal(legacy?.score, 86);
    const selfSigned = f.find((x) => x.dst_ip === '203.0.113.89');
    assert.equal(selfSigned?.selfSigned, true);
    assert.equal(selfSigned?.score, 68);
    assert.ok(!f.some((x) => x.dst_ip === '203.0.113.88' || x.dst_ip === '10.0.0.9'));
  });
});

test('TLS non-standard ports: flags repeated external TLS on uncommon ports, ignores standard ports, internal hosts and one-offs', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 4; i++) {
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 4444, proto: 'tls', dst_host: 'sync-update.example', tls_version: 'TLSv12' });
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '203.0.113.70', dst_port: 443, proto: 'tls', tls_version: 'TLSv13' });
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '203.0.113.71', dst_port: 8443, proto: 'tls', tls_version: 'TLSv13' });
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 4444, proto: 'tls', tls_version: 'TLSv12' });
    }
    insertEvent(db, ds, { ts: 10, src_ip: '10.0.0.5', dst_ip: '203.0.113.67', dst_port: 9000, proto: 'tls', tls_version: 'TLSv12' });
    insertEvent(db, ds, { ts: 11, src_ip: '10.0.0.5', dst_ip: '203.0.113.67', dst_port: 9000, proto: 'tls', tls_version: 'TLSv12' });
    const f = huntTlsNonStdPort(db, ds);
    assert.equal(f.length, 1);
    assert.equal(f[0]?.dst_ip, '203.0.113.66');
    assert.equal(f[0]?.dst_port, 4444);
    assert.equal(f[0]?.sessions, 4);
    assert.equal(f[0]?.host, 'sync-update.example');
    assert.equal(f[0]?.score, 60);
    assert.ok(!f.some((x) => x.dst_ip === '203.0.113.70' || x.dst_ip === '203.0.113.71' || x.dst_ip === '10.0.0.9' || x.dst_ip === '203.0.113.67'));
  });
});

test('HTTP non-standard ports: flags repeated external HTTP on uncommon ports, ignores standard web ports, internal hosts and two-request noise', () => {
  withTempDb((db, ds) => {
    for (let i = 0; i < 4; i++) {
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '203.0.113.66', dst_port: 4444, dst_host: 'sync-update.example', method: 'GET', uri: '/api/status', status: 200 });
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '203.0.113.70', dst_port: 443, method: 'GET', uri: '/', status: 200 });
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '203.0.113.71', dst_port: 8080, method: 'GET', uri: '/', status: 200 });
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 4444, method: 'GET', uri: '/health', status: 200 });
    }
    insertEvent(db, ds, { ts: 10, src_ip: '10.0.0.5', dst_ip: '203.0.113.67', dst_port: 9000, method: 'GET', uri: '/ping', status: 200 });
    insertEvent(db, ds, { ts: 11, src_ip: '10.0.0.5', dst_ip: '203.0.113.67', dst_port: 9000, method: 'GET', uri: '/ping', status: 200 });
    const f = huntHttpNonStdPort(db, ds);
    assert.equal(f.length, 1);
    assert.equal(f[0]?.dst_ip, '203.0.113.66');
    assert.equal(f[0]?.dst_port, 4444);
    assert.equal(f[0]?.requests, 4);
    assert.equal(f[0]?.host, 'sync-update.example');
    assert.equal(f[0]?.score, 60);
    assert.ok(!f.some((x) => x.dst_ip === '203.0.113.70' || x.dst_ip === '203.0.113.71' || x.dst_ip === '10.0.0.9' || x.dst_ip === '203.0.113.67'));
  });
});

test('encoded HTTP URIs: matches base64-shaped payloads and ignores hex IDs, dotted JWTs, static assets, internal pairs and one-offs', () => {
  const payload = 'eyJ1c2VyIjoianNtaXRoIiwic3RhZ2UiOiJwYXlyb2xsLTIwMjYuemlwIiwic2VxIjoxfQ==';
  assert.deepEqual(encodedUriSegments(`/collect?d=${payload}`), [payload]);
  assert.deepEqual(encodedUriSegments('/files/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'), []);
  assert.deepEqual(encodedUriSegments('/search?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJqc21pdGgifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'), []);
  assert.deepEqual(encodedUriSegments('/assets/app.AbCdEf1234567890GhIjKlMnOpQrStUvWxYz0123456789-bundle.js'), []);
  assert.deepEqual(encodedUriSegments('/normal/path/with-a-long-kebab-case-slug-name-that-is-not-encoded'), []);
  withTempDb((db, ds) => {
    for (let i = 0; i < 6; i++) {
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '203.0.113.80', dst_host: 'telemetry-sync.example', uri: `/collect?d=${payload}`, status: 200 });
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '203.0.113.81', dst_host: 'www.example.com', uri: '/files/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', status: 200 });
      insertEvent(db, ds, { ts: i, src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_host: 'internal-app', uri: `/internal?d=${payload}`, status: 200 });
    }
    insertEvent(db, ds, { ts: 10, src_ip: '10.0.0.5', dst_ip: '203.0.113.82', dst_host: 'oneoff.example', uri: `/once?d=${payload}`, status: 200 });
    const f = huntHttpEncodedUri(db, ds);
    assert.equal(f.length, 1);
    assert.equal(f[0]?.src_ip, '10.0.0.5');
    assert.equal(f[0]?.dst_ip, '203.0.113.80');
    assert.equal(f[0]?.host, 'telemetry-sync.example');
    assert.equal(f[0]?.requests, 6);
    assert.equal(f[0]?.uris, 1);
    assert.equal(f[0]?.maxLen, payload.length);
    assert.equal(f[0]?.score, 73);
    assert.ok(!f.some((x) => x.dst_ip === '203.0.113.81' || x.dst_ip === '10.0.0.9' || x.dst_ip === '203.0.113.82'));
  });
});
