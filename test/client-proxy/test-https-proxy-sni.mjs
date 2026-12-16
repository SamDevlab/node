// Tests that proxyEnv sends TLS SNI when connecting to an https:// proxy by hostname,
// omits SNI when the proxy host is an IP literal, and preserves plain http:// proxy behavior.

import * as common from '../common/index.mjs';
import fixtures from '../common/fixtures.js';
import assert from 'node:assert';
import http from 'node:http';
import { once } from 'node:events';

if (!common.hasCrypto) {
  common.skip('missing crypto');
}

const { default: https } = await import('node:https');
const tls = await import('node:tls');

if (process.env.CHILD_EXTRA_CA_READY !== '1') {
  const { code, signal, stderr, stdout } = await common.spawnPromisified(
    process.execPath,
    [import.meta.filename],
    {
      env: {
        ...process.env,
        CHILD_EXTRA_CA_READY: '1',
        NODE_EXTRA_CA_CERTS: fixtures.path('keys', 'fake-startcom-root-cert.pem'),
      },
    },
  );
  assert.strictEqual(stderr.trim(), '');
  assert.strictEqual(code, 0, `child exited with ${code}, stdout=${stdout}`);
  assert.strictEqual(signal, null);
  process.exit(0);
}

const key = fixtures.readKey('agent9-key.pem');
const cert = fixtures.readKey('agent9-cert.pem');

async function captureProxySni(proxyHost, requestFn) {
  let observedSniCallback = null;
  let observedSecureServername = null;
  const server = tls.createServer({
    key,
    cert,
    SNICallback(servername, cb) {
      observedSniCallback = servername;
      cb(null, tls.createSecureContext({ key, cert }));
    },
  }, (socket) => {
    observedSecureServername = socket.servername;
    socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  });
  server.on('tlsClientError', () => {});
  server.listen(0, proxyHost);
  await once(server, 'listening');

  const hostForUrl = proxyHost.includes(':') ? `[${proxyHost}]` : proxyHost;
  const proxyUrl = `https://${hostForUrl}:${server.address().port}`;
  await new Promise((resolve) => {
    const req = requestFn(proxyUrl);
    req.on('error', resolve);
    req.on('close', resolve);
  });

  server.close();
  return { observedSniCallback, observedSecureServername };
}

// 1. Positive: https.Agent sends SNI when connecting to https://localhost proxy.
{
  const res = await captureProxySni('localhost', (proxyUrl) => {
    const agent = new https.Agent({ proxyEnv: { HTTPS_PROXY: proxyUrl } });
    return https.get('https://example.com/', { agent });
  });
  assert.strictEqual(res.observedSniCallback, 'localhost');
  assert.strictEqual(res.observedSecureServername, 'localhost');
}

// 2. Positive: http.Agent sends SNI when connecting to https://localhost proxy.
{
  const res = await captureProxySni('localhost', (proxyUrl) => {
    const agent = new http.Agent({ proxyEnv: { HTTP_PROXY: proxyUrl } });
    return http.get('http://example.com/', { agent });
  });
  assert.strictEqual(res.observedSniCallback, 'localhost');
  assert.strictEqual(res.observedSecureServername, 'localhost');
}

// 3. Negative: https.Agent must not send an IPv4 literal as TLS SNI.
{
  const res = await captureProxySni('127.0.0.1', (proxyUrl) => {
    const agent = new https.Agent({ proxyEnv: { HTTPS_PROXY: proxyUrl } });
    return https.get('https://example.com/', { agent });
  });
  assert.strictEqual(res.observedSniCallback, null);
  assert.strictEqual(res.observedSecureServername, null);
}

// 4. Negative: https.Agent must not send an IPv6 literal as TLS SNI.
if (common.hasIPv6) {
  const res = await captureProxySni('::1', (proxyUrl) => {
    const agent = new https.Agent({ proxyEnv: { HTTPS_PROXY: proxyUrl } });
    return https.get('https://example.com/', { agent });
  });
  assert.strictEqual(res.observedSniCallback, null);
  assert.strictEqual(res.observedSecureServername, null);
}

// 5. Control: plain http:// proxy continues working without TLS.
{
  let receivedReqUrl = null;
  const plainProxy = http.createServer((req, res) => {
    receivedReqUrl = req.url;
    res.writeHead(200);
    res.end('ok');
  });
  plainProxy.listen(0, 'localhost');
  await once(plainProxy, 'listening');

  const agent = new http.Agent({ proxyEnv: { HTTP_PROXY: `http://localhost:${plainProxy.address().port}` } });
  const body = await new Promise((resolve, reject) => {
    http.get('http://example.com/ok', { agent }, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve(data));
    }).on('error', reject);
  });
  assert.strictEqual(receivedReqUrl, 'http://example.com/ok');
  assert.strictEqual(body, 'ok');
  plainProxy.close();
}

// 6. Positive: --use-env-proxy global agent path sends SNI to https://localhost proxy.
{
  let observedSni = null;
  const server = tls.createServer({
    key,
    cert,
    SNICallback(servername, cb) {
      observedSni = servername;
      cb(null, tls.createSecureContext({ key, cert }));
    },
  }, (socket) => {
    socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  });
  server.on('tlsClientError', () => {});
  server.listen(0, 'localhost');
  await once(server, 'listening');

  const proxyUrl = `https://localhost:${server.address().port}`;
  await common.spawnPromisified(
    process.execPath,
    [
      '--use-env-proxy',
      '-e',
      "import('node:https').then(({ default: h }) => h.get('https://example.com/').on('error', () => {}))",
    ],
    {
      env: {
        ...process.env,
        HTTPS_PROXY: proxyUrl,
      },
    },
  );
  server.close();
  assert.strictEqual(observedSni, 'localhost');
}
