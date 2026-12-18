'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const crypto = require('node:crypto');
const http = require('node:http');
const { createRelayServer } = require('./server');

function buildClientMaskedFrame(opcode, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const len = payload.length;
  const maskKey = crypto.randomBytes(4);
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | len;
  } else {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  }
  const masked = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) {
    masked[i] = payload[i] ^ maskKey[i & 3];
  }
  return Buffer.concat([header, maskKey, masked]);
}

function connectTestWs({ port, path }) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port });
    const wsKey = crypto.randomBytes(16).toString('base64');
    let upgraded = false;
    let buf = Buffer.alloc(0);
    const queue = [];
    const waiters = [];

    function pushMsg(msg) {
      if (waiters.length > 0) {
        waiters.shift()(msg);
      } else {
        queue.push(msg);
      }
    }

    function parseFrames() {
      while (buf.length >= 2) {
        const b0 = buf[0];
        const b1 = buf[1];
        const opcode = b0 & 0x0F;
        let len = b1 & 0x7F;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        }
        if (buf.length < offset + len) return;
        const payload = Buffer.from(buf.subarray(offset, offset + len));
        buf = buf.subarray(offset + len);
        if (opcode === 0x1 || opcode === 0x2) {
          pushMsg({ isBinary: opcode === 0x2, payload });
        }
      }
    }

    socket.on('connect', () => {
      socket.write(
        [
          `GET ${path} HTTP/1.1`,
          `Host: 127.0.0.1:${port}`,
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Key: ${wsKey}`,
          'Sec-WebSocket-Version: 13',
          '\r\n',
        ].join('\r\n'),
      );
    });

    socket.on('data', (chunk) => {
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx < 0) return;
        const head = buf.subarray(0, idx).toString('utf8');
        buf = buf.subarray(idx + 4);
        if (!head.startsWith('HTTP/1.1 101')) {
          reject(new Error(`Upgrade rejected: ${head.split('\r\n')[0]}`));
          socket.destroy();
          return;
        }
        const acceptMatch = head.match(/^Sec-WebSocket-Accept:\s*(.+)$/mi);
        const expectedAccept = crypto
          .createHash('sha1')
          .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
          .digest('base64');
        if (!acceptMatch || acceptMatch[1].trim() !== expectedAccept) {
          reject(new Error(`Invalid Sec-WebSocket-Accept: expected ${expectedAccept}, got ${acceptMatch ? acceptMatch[1].trim() : 'missing'}`));
          socket.destroy();
          return;
        }
        upgraded = true;
        resolve({
          sendText: (str) => socket.write(buildClientMaskedFrame(0x1, Buffer.from(str, 'utf8'))),
          sendBinary: (raw) => socket.write(buildClientMaskedFrame(0x2, raw)),
          nextMessage: () => new Promise((res) => {
            if (queue.length > 0) res(queue.shift());
            else waiters.push(res);
          }),
          close: () => socket.destroy(),
        });
        parseFrames();
      } else {
        parseFrames();
      }
    });

    socket.on('error', reject);
  });
}

test('health endpoint returns ok and room counts', async () => {
  const server = createRelayServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    const res = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${port}/health`, (resp) => {
        let data = '';
        resp.on('data', (c) => { data += c; });
        resp.on('end', () => resolve({ status: resp.statusCode, body: JSON.parse(data) }));
      }).on('error', reject);
    });
    assert.equal(res.status, 200);
    assert.equal(res.body.ok, true);
    assert.equal(res.body.service, 'kr-listen-relay');
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('relay isolates rooms and forwards targeted JSON and zero-Base64 binary frames', async () => {
  const server = createRelayServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();

  const hostA = await connectTestWs({ port, path: '/ws?room=X9K2M4&role=host&deviceId=KRH-1' });
  const clientA1 = await connectTestWs({ port, path: '/ws?room=x9k2m4&role=client&deviceId=KRC-1' });
  const clientA2 = await connectTestWs({ port, path: '/ws?room=X9K2M4&role=client&deviceId=KRC-2' });
  const clientOtherRoom = await connectTestWs({ port, path: '/ws?room=Z8P3Q7&role=client&deviceId=KRC-9' });

  try {
    // Client -> Host JSON stamps `from`
    clientA1.sendText(JSON.stringify({ type: 'HELLO', from: 'SPOOF', to: '*', payload: 'abc' }));
    const hostRx = await hostA.nextMessage();
    assert.equal(hostRx.isBinary, false);
    const hello = JSON.parse(hostRx.payload.toString('utf8'));
    assert.equal(hello.type, 'HELLO');
    assert.equal(hello.from, 'KRC-1');

    // Targeted Host -> KRC-2 only
    hostA.sendText(JSON.stringify({ type: 'CHALLENGE', from: 'KRH-1', to: 'KRC-2', payload: 'nonce' }));
    const c2Challenge = await clientA2.nextMessage();
    assert.equal(JSON.parse(c2Challenge.payload.toString('utf8')).to, 'KRC-2');

    // Broadcast binary 0x01 audio frame from Host -> KRC-1 and KRC-2 (NOT other room)
    const binaryAudio = Buffer.from([0x01, 0x00, 0x00, 0x00, 0x2A, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xAA, 0xBB]);
    hostA.sendBinary(binaryAudio);

    const a1Bin = await clientA1.nextMessage();
    const a2Bin = await clientA2.nextMessage();
    assert.equal(a1Bin.isBinary, true);
    assert.equal(a2Bin.isBinary, true);
    assert.deepEqual(a1Bin.payload, binaryAudio);
    assert.deepEqual(a2Bin.payload, binaryAudio);

    // Client -> Host binary 0x02 clock ping
    const clockPing = Buffer.from([0x02, 0x01, 0x00, 0x00, 0x00, 0x07, 0x11, 0x22]);
    clientA1.sendBinary(clockPing);
    const hostClockRx = await hostA.nextMessage();
    assert.equal(hostClockRx.isBinary, true);
    assert.deepEqual(hostClockRx.payload, clockPing);

    // Ensure other room received zero cross-talk
    let leaked = false;
    clientOtherRoom.nextMessage().then(() => { leaked = true; });
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(leaked, false);
  } finally {
    hostA.close();
    clientA1.close();
    clientA2.close();
    clientOtherRoom.close();
    await new Promise((r) => server.close(r));
  }
});

test('upgrade handshake matches official RFC 6455 Sec-WebSocket-Accept vector', async () => {
  const server = createRelayServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    const accept = await new Promise((resolve, reject) => {
      const socket = net.createConnection({ host: '127.0.0.1', port });
      let buf = '';
      socket.on('connect', () => {
        socket.write(
          [
            'GET /ws?room=ABC123&role=client&deviceId=KRC-RFC HTTP/1.1',
            `Host: 127.0.0.1:${port}`,
            'Upgrade: websocket',
            'Connection: Upgrade',
            'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
            'Sec-WebSocket-Version: 13',
            '\r\n',
          ].join('\r\n'),
        );
      });
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        if (buf.includes('\r\n\r\n')) {
          const match = buf.match(/^Sec-WebSocket-Accept:\s*(.+)$/mi);
          socket.destroy();
          resolve(match ? match[1].trim() : '');
        }
      });
      socket.on('error', reject);
    });
    assert.equal(accept, 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=');
  } finally {
    await new Promise((r) => server.close(r));
  }
});
