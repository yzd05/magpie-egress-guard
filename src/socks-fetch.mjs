import { connect } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';

const HEADER_END = Buffer.from('\r\n\r\n', 'ascii');

function connectSocket(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = connect({ host, port });
    const timer = setTimeout(() => {
      socket.destroy(new Error(`TCP connect timeout (${timeoutMs}ms)`));
    }, timeoutMs);
    socket.once('connect', () => {
      clearTimeout(timer);
      resolve(socket);
    });
    socket.once('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function createBufferedReader(socket) {
  let pending = Buffer.alloc(0);
  let closed = false;
  let lastError = null;

  const onBaseError = (error) => {
    lastError = error;
  };
  const onBaseClose = () => {
    closed = true;
  };

  socket.on('error', onBaseError);
  socket.on('close', onBaseClose);
  socket.pause();

  const readExact = (length, timeoutMs, label = 'SOCKS5') => new Promise((resolve, reject) => {
    if (length <= 0) {
      resolve(Buffer.alloc(0));
      return;
    }
    if (pending.length >= length) {
      const head = pending.subarray(0, length);
      pending = pending.subarray(length);
      resolve(head);
      return;
    }
    if (lastError) {
      reject(lastError);
      return;
    }
    if (closed) {
      reject(new Error(`${label} connection closed early`));
      return;
    }

    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`${label} read timeout`));
    }, timeoutMs);

    const cleanup = () => {
      clearTimeout(timer);
      socket.pause();
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
      socket.off('end', onClose);
    };

    const onError = (error) => {
      cleanup();
      reject(error);
    };

    const onClose = () => {
      cleanup();
      reject(new Error(`${label} connection closed early`));
    };

    const onData = (chunk) => {
      pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);
      if (pending.length >= length) {
        cleanup();
        const head = pending.subarray(0, length);
        pending = pending.subarray(length);
        resolve(head);
      }
    };

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('close', onClose);
    socket.once('end', onClose);
    socket.resume();
  });

  const readUntil = (marker, timeoutMs, maxBytes, label = 'HTTP') => new Promise((resolve, reject) => {
    const checkPending = () => {
      const idx = pending.indexOf(marker);
      if (idx >= 0) {
        const head = pending.subarray(0, idx);
        pending = pending.subarray(idx + marker.length);
        return { done: true, head };
      }
      if (pending.length > maxBytes) {
        return { error: new Error(`${label} response headers too large`) };
      }
      return { done: false };
    };

    const initial = checkPending();
    if (initial.done) {
      resolve(initial.head);
      return;
    }
    if (initial.error) {
      reject(initial.error);
      return;
    }
    if (lastError) {
      reject(lastError);
      return;
    }
    if (closed) {
      reject(new Error('Connection closed before headers'));
      return;
    }

    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`${label} header read timeout`));
    }, timeoutMs);

    const cleanup = () => {
      clearTimeout(timer);
      socket.pause();
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
      socket.off('end', onClose);
    };

    const onError = (error) => {
      cleanup();
      reject(error);
    };

    const onClose = () => {
      cleanup();
      reject(new Error('Connection closed before headers'));
    };

    const onData = (chunk) => {
      pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);
      const state = checkPending();
      if (state.done) {
        cleanup();
        resolve(state.head);
      } else if (state.error) {
        cleanup();
        reject(state.error);
      }
    };

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('close', onClose);
    socket.once('end', onClose);
    socket.resume();
  });

  const detach = (unshiftRest = false) => {
    socket.pause();
    socket.off('error', onBaseError);
    socket.off('close', onBaseClose);
    const rest = pending;
    pending = Buffer.alloc(0);
    if (unshiftRest && rest.length > 0) {
      socket.unshift(rest);
      return Buffer.alloc(0);
    }
    return rest;
  };

  return { readExact, readUntil, detach };
}

function writeBuffer(socket, buf) {
  return new Promise((resolve, reject) => {
    socket.write(buf, (error) => (error ? reject(error) : resolve()));
  });
}

async function openSocks5Tunnel(proxyHost, proxyPort, targetHost, targetPort, timeoutMs, auth) {
  const socket = await connectSocket(proxyHost, proxyPort, timeoutMs);
  const reader = createBufferedReader(socket);
  try {
    const hasAuth = Boolean(auth?.username);
    const methods = hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]);
    await writeBuffer(socket, methods);
    const greeting = await reader.readExact(2, timeoutMs, 'SOCKS5');
    if (greeting[0] !== 0x05) throw new Error('Invalid SOCKS5 version');
    if (greeting[1] === 0x02) {
      if (!hasAuth) throw new Error('SOCKS5 proxy requires authentication');
      const uBuf = Buffer.from(auth.username, 'utf8');
      const pBuf = Buffer.from(auth.password || '', 'utf8');
      await writeBuffer(socket, Buffer.concat([Buffer.from([0x01, uBuf.length]), uBuf, Buffer.from([pBuf.length]), pBuf]));
      const authReply = await reader.readExact(2, timeoutMs, 'SOCKS5');
      if (authReply[1] !== 0x00) throw new Error('SOCKS5 authentication failed');
    } else if (greeting[1] !== 0x00) {
      throw new Error(`Unsupported SOCKS5 auth method: ${greeting[1]}`);
    }

    const hostBuf = Buffer.from(targetHost, 'utf8');
    if (hostBuf.length > 255) throw new Error('Target hostname too long');
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    await writeBuffer(socket, Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]));

    const header = await reader.readExact(4, timeoutMs, 'SOCKS5');
    if (header[0] !== 0x05 || header[1] !== 0x00) {
      throw new Error(`SOCKS5 connect rejected: code ${header[1]}`);
    }
    if (header[3] === 0x01) {
      await reader.readExact(6, timeoutMs, 'SOCKS5');
    } else if (header[3] === 0x04) {
      await reader.readExact(18, timeoutMs, 'SOCKS5');
    } else if (header[3] === 0x03) {
      const lenBuf = await reader.readExact(1, timeoutMs, 'SOCKS5');
      await reader.readExact(lenBuf[0] + 2, timeoutMs, 'SOCKS5');
    } else {
      throw new Error(`Unexpected SOCKS5 atyp: ${header[3]}`);
    }
    reader.detach(true);
    return socket;
  } catch (error) {
    reader.detach(false);
    socket.destroy();
    throw error;
  }
}

async function openHttpConnectTunnel(proxyHost, proxyPort, targetHost, targetPort, timeoutMs, auth) {
  const socket = await connectSocket(proxyHost, proxyPort, timeoutMs);
  const reader = createBufferedReader(socket);
  try {
    const authHeader = auth?.username
      ? `Proxy-Authorization: Basic ${Buffer.from(`${auth.username}:${auth.password || ''}`).toString('base64')}\r\n`
      : '';
    const req = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n${authHeader}Connection: keep-alive\r\n\r\n`;
    await writeBuffer(socket, Buffer.from(req, 'utf8'));
    const headBuf = await reader.readUntil(HEADER_END, timeoutMs, 16384, 'HTTP CONNECT');
    const firstLine = headBuf.toString('latin1').split('\r\n')[0] || '';
    if (!/^HTTP\/1\.[01]\s+200\b/.test(firstLine)) {
      throw new Error(`HTTP CONNECT rejected: ${firstLine}`);
    }
    reader.detach(true);
    return socket;
  } catch (error) {
    reader.detach(false);
    socket.destroy();
    throw error;
  }
}

function decodeChunkedBody(buffer) {
  const out = [];
  let offset = 0;
  while (offset < buffer.length) {
    const lineEnd = buffer.indexOf('\r\n', offset);
    if (lineEnd < 0) break;
    const sizeHex = buffer.subarray(offset, lineEnd).toString('ascii').split(';')[0].trim();
    const size = Number.parseInt(sizeHex, 16);
    if (!Number.isFinite(size) || size === 0) break;
    const start = lineEnd + 2;
    const end = Math.min(buffer.length, start + size);
    out.push(buffer.subarray(start, end));
    offset = end + 2;
  }
  return Buffer.concat(out);
}

function decompressBody(buffer, contentEncoding, truncated) {
  const enc = String(contentEncoding || '').trim().toLowerCase();
  if (!enc || enc === 'identity') return buffer;
  try {
    if (enc === 'gzip' || enc === 'x-gzip') return gunzipSync(buffer);
    if (enc === 'deflate') return inflateSync(buffer);
    if (enc === 'br') return brotliDecompressSync(buffer);
  } catch {
    if (truncated) return buffer;
  }
  return buffer;
}

function readResponseStream(stream, initialRest, headers, timeoutMs, maxBytes, truncateOnMaxBytes, responseType = 'text') {
  return new Promise((resolve, reject) => {
    const contentLength = headers['content-length'] ? Number(headers['content-length']) : null;
    const isChunked = String(headers['transfer-encoding'] || '').toLowerCase().includes('chunked');
    const chunks = initialRest.length > 0 ? [initialRest] : [];
    let total = initialRest.length;
    let settled = false;

    const finalize = (truncated = false) => {
      if (settled) return;
      settled = true;
      cleanup();
      let raw = Buffer.concat(chunks);
      if (truncated && raw.length > maxBytes) {
        raw = raw.subarray(0, maxBytes);
      }
      const decoded = isChunked
        ? decodeChunkedBody(raw)
        : contentLength !== null
          ? raw.subarray(0, contentLength)
          : raw;
      const bodyBuf = decompressBody(decoded, headers['content-encoding'], truncated);
      resolve(responseType === 'buffer' ? bodyBuf : bodyBuf.toString('utf8'));
    };

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error('HTTP body read timeout'));
    }, timeoutMs);

    const cleanup = () => {
      clearTimeout(timer);
      stream.off('data', onData);
      stream.off('end', onEnd);
      stream.off('close', onClose);
      stream.off('error', onError);
    };

    const onError = (error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };

    const onEnd = () => finalize(false);

    const onClose = () => {
      if (settled) return;
      if (total > 0 && contentLength === null && !isChunked) {
        finalize(false);
        return;
      }
      settled = true;
      cleanup();
      reject(new Error('HTTP connection closed early'));
    };

    const checkComplete = () => {
      if (truncateOnMaxBytes && total >= maxBytes) {
        finalize(true);
        return true;
      }
      if (!truncateOnMaxBytes && total > maxBytes) {
        settled = true;
        cleanup();
        reject(new Error(`Response exceeded ${maxBytes} bytes`));
        return true;
      }
      if (contentLength !== null && total >= contentLength) {
        finalize(false);
        return true;
      }
      if (isChunked) {
        const joined = Buffer.concat(chunks);
        if (joined.includes('\r\n0\r\n\r\n') || joined.subarray(0, 5).toString('ascii') === '0\r\n\r\n') {
          finalize(false);
          return true;
        }
      }
      return false;
    };

    const onData = (chunk) => {
      chunks.push(chunk);
      total += chunk.length;
      checkComplete();
    };

    if (checkComplete()) return;
    stream.on('data', onData);
    stream.once('end', onEnd);
    stream.once('close', onClose);
    stream.once('error', onError);
    stream.resume();
  });
}

export async function proxiedRequest(targetUrl, options = {}) {
  const {
    proxy = '',
    method = 'GET',
    headers = {},
    body = '',
    timeoutMs = 10000,
    maxBytes = 256 * 1024,
    truncateOnMaxBytes = false,
    responseType = 'text',
  } = options;

  const target = new URL(targetUrl);
  const isHttps = target.protocol === 'https:';
  const targetPort = Number(target.port) || (isHttps ? 443 : 80);
  const startMs = performance.now();

  let transport;
  let tlsMs = null;

  if (proxy) {
    const proxyUrl = new URL(proxy);
    const proxyPort = Number(proxyUrl.port) || (proxyUrl.protocol.startsWith('socks5') ? 1080 : 8080);
    const auth = proxyUrl.username ? { username: decodeURIComponent(proxyUrl.username), password: decodeURIComponent(proxyUrl.password || '') } : null;
    if (proxyUrl.protocol === 'socks5:' || proxyUrl.protocol === 'socks5h:') {
      transport = await openSocks5Tunnel(proxyUrl.hostname, proxyPort, target.hostname, targetPort, timeoutMs, auth);
    } else if (proxyUrl.protocol === 'http:' || proxyUrl.protocol === 'https:') {
      if (isHttps) {
        transport = await openHttpConnectTunnel(proxyUrl.hostname, proxyPort, target.hostname, targetPort, timeoutMs, auth);
      } else {
        transport = await connectSocket(proxyUrl.hostname, proxyPort, timeoutMs);
      }
    } else {
      throw new Error(`Unsupported proxy protocol: ${proxyUrl.protocol}`);
    }
  } else {
    transport = await connectSocket(target.hostname, targetPort, timeoutMs);
  }

  let stream = transport;
  try {
    if (isHttps) {
      const tlsStart = performance.now();
      stream = await new Promise((resolve, reject) => {
        const tlsSock = tlsConnect({
          socket: transport,
          servername: target.hostname,
          ALPNProtocols: ['http/1.1'],
        });
        const timer = setTimeout(() => {
          tlsSock.destroy(new Error('TLS handshake timeout'));
        }, timeoutMs);
        tlsSock.once('secureConnect', () => {
          clearTimeout(timer);
          tlsMs = Math.round(performance.now() - tlsStart);
          resolve(tlsSock);
        });
        tlsSock.once('error', (error) => {
          clearTimeout(timer);
          reject(error);
        });
      });
    }

    const useAbsolutePath = Boolean(proxy && !isHttps && new URL(proxy).protocol.startsWith('http'));
    const pathPart = useAbsolutePath ? target.href : `${target.pathname || '/'}${target.search || ''}`;
    const bodyBuf = typeof body === 'string'
      ? (body.length > 0 ? Buffer.from(body, 'utf8') : null)
      : Buffer.isBuffer(body) && body.length > 0
        ? body
        : null;
    const reqHeaders = {
      Host: target.host,
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      Accept: '*/*',
      'Accept-Encoding': 'identity',
      Connection: 'close',
      ...(bodyBuf ? { 'Content-Length': String(bodyBuf.length) } : {}),
      ...headers,
    };
    const headerLines = Object.entries(reqHeaders).map(([k, v]) => `${k}: ${v}`).join('\r\n');
    const rawHeader = Buffer.from(`${method.toUpperCase()} ${pathPart} HTTP/1.1\r\n${headerLines}\r\n\r\n`, 'utf8');
    await writeBuffer(stream, bodyBuf ? Buffer.concat([rawHeader, bodyBuf]) : rawHeader);

    const httpReader = createBufferedReader(stream);
    let headBuf;
    let rest;
    try {
      headBuf = await httpReader.readUntil(HEADER_END, timeoutMs, 32768, 'HTTP');
      rest = httpReader.detach(false);
    } catch (error) {
      httpReader.detach(false);
      throw error;
    }

    const lines = headBuf.toString('latin1').split('\r\n');
    const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})/.exec(lines[0] || '');
    const status = statusMatch ? Number(statusMatch[1]) : 0;
    const resHeaders = {};
    for (let i = 1; i < lines.length; i++) {
      const sep = lines[i].indexOf(':');
      if (sep <= 0) continue;
      const key = lines[i].slice(0, sep).trim().toLowerCase();
      const val = lines[i].slice(sep + 1).trim();
      resHeaders[key] = resHeaders[key] ? `${resHeaders[key]}, ${val}` : val;
    }

    const resBody = method.toUpperCase() === 'HEAD' || status === 204 || status === 304
      ? (responseType === 'buffer' ? Buffer.alloc(0) : '')
      : await readResponseStream(stream, rest, resHeaders, timeoutMs, maxBytes, truncateOnMaxBytes, responseType);

    return {
      status,
      headers: resHeaders,
      body: resBody,
      tlsMs,
      totalMs: Math.round(performance.now() - startMs),
    };
  } finally {
    stream.destroy();
    if (stream !== transport) transport.destroy();
  }
}
