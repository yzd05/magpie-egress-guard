import assert from 'node:assert/strict';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { connect } from 'node:net';
import test from 'node:test';
import { validateMirrorPrefix } from '../src/mihomo-download.mjs';
import { proxiedRequest } from '../src/socks-fetch.mjs';

test('proxiedRequest handles single-packet SOCKS5 reply and truncateOnMaxBytes', async () => {
  const largePayload = 'A'.repeat(60000);
  const httpSrv = createHttpServer((req, res) => {
    if (req.url === '/large') {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'X-Test-Flag': 'seen' });
      res.end(largePayload);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ip=198.51.100.77\nloc=US\nwarp=off\n');
  });
  await new Promise((resolve) => httpSrv.listen(0, '127.0.0.1', resolve));
  const httpPort = httpSrv.address().port;

  const socksSrv = createNetServer((client) => {
    let stage = 0;
    client.on('data', (chunk) => {
      if (stage === 0) {
        stage = 1;
        client.write(Buffer.from([0x05, 0x00]));
        return;
      }
      if (stage === 1) {
        stage = 2;
        const atyp = chunk[3];
        let targetHost = '127.0.0.1';
        let targetPort = httpPort;
        if (atyp === 0x03) {
          const len = chunk[4];
          targetHost = chunk.subarray(5, 5 + len).toString('utf8');
          targetPort = chunk.readUInt16BE(5 + len);
        }
        const upstream = connect({ host: targetHost, port: targetPort });
        upstream.once('connect', () => {
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));
          client.pipe(upstream);
          upstream.pipe(client);
        });
        upstream.once('error', () => client.destroy());
      }
    });
  });
  await new Promise((resolve) => socksSrv.listen(0, '127.0.0.1', resolve));
  const socksPort = socksSrv.address().port;

  try {
    const res = await proxiedRequest(`http://127.0.0.1:${httpPort}/cdn-cgi/trace`, {
      proxy: `socks5://127.0.0.1:${socksPort}`,
      timeoutMs: 3000,
    });
    assert.equal(res.status, 200);
    assert.ok(res.body.includes('ip=198.51.100.77'));

    const truncated = await proxiedRequest(`http://127.0.0.1:${httpPort}/large`, {
      proxy: `socks5://127.0.0.1:${socksPort}`,
      timeoutMs: 3000,
      maxBytes: 4096,
      truncateOnMaxBytes: true,
    });
    assert.equal(truncated.status, 200);
    assert.equal(truncated.headers['x-test-flag'], 'seen');
    assert.ok(truncated.body.length >= 4000 && truncated.body.length <= 4096);
    assert.ok(truncated.body.startsWith('AAAA'));

    const bufRes = await proxiedRequest(`http://127.0.0.1:${httpPort}/cdn-cgi/trace`, {
      proxy: `socks5://127.0.0.1:${socksPort}`,
      timeoutMs: 3000,
      responseType: 'buffer',
    });
    assert.equal(Buffer.isBuffer(bufRes.body), true);
    assert.ok(bufRes.body.toString('utf8').includes('ip=198.51.100.77'));

    assert.equal(validateMirrorPrefix(''), '');
    assert.equal(validateMirrorPrefix('https://mirror.example.com/'), 'https://mirror.example.com');
    assert.throws(() => validateMirrorPrefix('http://insecure.example.com'), /https:\/\//);

    await assert.rejects(
      () => proxiedRequest(`http://127.0.0.1:${httpPort}/large`, {
        proxy: `socks5://127.0.0.1:${socksPort}`,
        timeoutMs: 3000,
        maxBytes: 4096,
        truncateOnMaxBytes: false,
      }),
      /Response exceeded 4096 bytes/,
    );
  } finally {
    await new Promise((resolve) => socksSrv.close(resolve));
    await new Promise((resolve) => httpSrv.close(resolve));
  }
});
