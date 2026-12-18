'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
//line added

const WS_MAGIC_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const OPCODE_CONTINUATION = 0x0;
const OPCODE_TEXT = 0x1;
const OPCODE_BINARY = 0x2;
const OPCODE_CLOSE = 0x8;
const OPCODE_PING = 0x9;
const OPCODE_PONG = 0xA;

const MAX_FRAME_BYTES = 2 * 1024 * 1024;
const MAX_CLIENT_BACKPRESSURE_BYTES = 512 * 1024;
const HEARTBEAT_INTERVAL_MS = 20_000;
const IDLE_ROOM_TTL_MS = 10 * 60 * 1000;
const ROOM_KEY_REGEX = /^[A-Z0-9]{6}$/;

function normalizeRoomKey(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  return ROOM_KEY_REGEX.test(cleaned) ? cleaned : '';
}

function encodeWsFrame(opcode, payloadBuf = Buffer.alloc(0)) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0F);
    header[1] = len;
  } else if (len <= 0xFFFF) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0F);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0F);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

class RelayPeerSocket {
  constructor(socket, meta) {
    this.socket = socket;
    this.roomKey = meta.roomKey;
    this.role = meta.role;
    this.deviceId = meta.deviceId;
    this.isAlive = true;
    this.closed = false;
    this._rxBuffer = Buffer.alloc(0);
    this._fragOpcode = null;
    this._fragChunks = [];
    this._fragBytes = 0;

    this.onMessage = null;
    this.onClose = null;

    this.socket.setNoDelay(true);
    this.socket.setKeepAlive(true, 15_000);
    this.socket.on('data', (chunk) => this._onData(chunk));
    this.socket.on('close', () => this._handleClosed());
    this.socket.on('error', () => this._handleClosed());
  }

  get writableHighWater() {
    return this.socket.writableLength > MAX_CLIENT_BACKPRESSURE_BYTES;
  }

  sendText(text) {
    if (this.closed || this.socket.destroyed) return false;
    try {
      this.socket.write(encodeWsFrame(OPCODE_TEXT, Buffer.from(text, 'utf8')));
      return true;
    } catch {
      return false;
    }
  }

  sendBinary(buffer, { dropIfCongested = false } = {}) {
    if (this.closed || this.socket.destroyed) return false;
    if (dropIfCongested && this.writableHighWater) return false;
    try {
      this.socket.write(encodeWsFrame(OPCODE_BINARY, buffer));
      return true;
    } catch {
      return false;
    }
  }

  sendPing() {
    if (this.closed || this.socket.destroyed) return;
    try {
      this.socket.write(encodeWsFrame(OPCODE_PING, Buffer.alloc(0)));
    } catch {
      this._handleClosed();
    }
  }

  close(code = 1000, reason = '') {
    if (this.closed) return;
    this.closed = true;
    try {
      const reasonBuf = Buffer.from(String(reason).slice(0, 120), 'utf8');
      const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
      payload.writeUInt16BE(code, 0);
      reasonBuf.copy(payload, 2);
      this.socket.end(encodeWsFrame(OPCODE_CLOSE, payload));
    } catch {
      try {
        this.socket.destroy();
      } catch {}
    }
  }

  _handleClosed() {
    if (this.closed) return;
    this.closed = true;
    if (typeof this.onClose === 'function') {
      this.onClose();
    }
  }

  _onData(chunk) {
    this._rxBuffer = this._rxBuffer.length === 0 ? chunk : Buffer.concat([this._rxBuffer, chunk]);
    while (this._rxBuffer.length >= 2 && !this.closed) {
      const b0 = this._rxBuffer[0];
      const b1 = this._rxBuffer[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0F;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7F;
      let offset = 2;

      if (len === 126) {
        if (this._rxBuffer.length < 4) return;
        len = this._rxBuffer.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (this._rxBuffer.length < 10) return;
        const bigLen = this._rxBuffer.readBigUInt64BE(2);
        if (bigLen > BigInt(MAX_FRAME_BYTES)) {
          this.close(1009, 'Frame too large');
          return;
        }
        len = Number(bigLen);
        offset = 10;
      }

      if (len > MAX_FRAME_BYTES) {
        this.close(1009, 'Frame too large');
        return;
      }

      const maskLen = masked ? 4 : 0;
      if (this._rxBuffer.length < offset + maskLen + len) return;

      let payload;
      if (masked) {
        const maskKey = this._rxBuffer.subarray(offset, offset + 4);
        const raw = this._rxBuffer.subarray(offset + 4, offset + 4 + len);
        payload = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) {
          payload[i] = raw[i] ^ maskKey[i & 3];
        }
      } else {
        payload = Buffer.from(this._rxBuffer.subarray(offset + maskLen, offset + maskLen + len));
      }

      this._rxBuffer = this._rxBuffer.subarray(offset + maskLen + len);
      this._handleFrame(fin, opcode, payload);
    }
  }

  _handleFrame(fin, opcode, payload) {
    this.isAlive = true;
    if (opcode === OPCODE_CLOSE) {
      let code = 1000;
      if (payload.length >= 2) {
        code = payload.readUInt16BE(0);
      }
      this.close(code, 'peer closed');
      this._handleClosed();
      return;
    }
    if (opcode === OPCODE_PING) {
      if (!this.closed && !this.socket.destroyed) {
        try {
          this.socket.write(encodeWsFrame(OPCODE_PONG, payload));
        } catch {}
      }
      return;
    }
    if (opcode === OPCODE_PONG) {
      return;
    }

    if (opcode === OPCODE_TEXT || opcode === OPCODE_BINARY) {
      if (fin) {
        if (typeof this.onMessage === 'function') {
          this.onMessage(payload, opcode === OPCODE_BINARY);
        }
      } else {
        this._fragOpcode = opcode;
        this._fragChunks = [payload];
        this._fragBytes = payload.length;
      }
      return;
    }

    if (opcode === OPCODE_CONTINUATION && this._fragOpcode !== null) {
      this._fragBytes += payload.length;
      if (this._fragBytes > MAX_FRAME_BYTES) {
        this.close(1009, 'Fragmented message too large');
        return;
      }
      this._fragChunks.push(payload);
      if (fin) {
        const full = Buffer.concat(this._fragChunks);
        const isBinary = this._fragOpcode === OPCODE_BINARY;
        this._fragOpcode = null;
        this._fragChunks = [];
        this._fragBytes = 0;
        if (typeof this.onMessage === 'function') {
          this.onMessage(full, isBinary);
        }
      }
    }
  }
}

function createRelayServer({
  heartbeatIntervalMs = HEARTBEAT_INTERVAL_MS,
  idleRoomTtlMs = IDLE_ROOM_TTL_MS,
  nowFn = () => Date.now(),
} = {}) {
  const rooms = new Map();
  const startedAtMs = nowFn();

  function getOrCreateRoom(roomKey) {
    let room = rooms.get(roomKey);
    if (!room) {
      room = {
        roomKey,
        host: null,
        clients: new Map(),
        lastActivityAt: nowFn(),
      };
      rooms.set(roomKey, room);
    }
    room.lastActivityAt = nowFn();
    return room;
  }

  function countConnections() {
    let count = 0;
    for (const room of rooms.values()) {
      if (room.host) count += 1;
      count += room.clients.size;
    }
    return count;
  }

  const server = http.createServer((req, res) => {
    const reqUrl = (req.url || '/').split('?')[0];
    if (req.method === 'GET' && (reqUrl === '/' || reqUrl === '/health')) {
      const body = JSON.stringify({
        ok: true,
        service: 'kr-listen-relay',
        rooms: rooms.size,
        connections: countConnections(),
        uptimeSec: Math.floor((nowFn() - startedAtMs) / 1000),
      });
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(body);
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  server.on('upgrade', (req, socket) => {
    const hostHeader = req.headers.host || 'localhost';
    let parsed;
    try {
      parsed = new URL(req.url || '/', `http://${hostHeader}`);
    } catch {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    if (parsed.pathname !== '/ws' && parsed.pathname !== '/') {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }

    const roomKey = normalizeRoomKey(parsed.searchParams.get('room') || parsed.searchParams.get('roomKey'));
    const role = String(parsed.searchParams.get('role') || '').trim().toLowerCase();
    const deviceId = String(parsed.searchParams.get('deviceId') || '').trim().slice(0, 64);

    if (!roomKey || (role !== 'host' && role !== 'client') || !deviceId) {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    const upgradeHeader = String(req.headers.upgrade || '').trim().toLowerCase();
    if (upgradeHeader !== 'websocket') {
      socket.write('HTTP/1.1 426 Upgrade Required\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
      socket.destroy();
      return;
    }

    const wsKey = req.headers['sec-websocket-key'];
    if (!wsKey || typeof wsKey !== 'string') {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    const acceptKey = crypto
      .createHash('sha1')
      .update(`${wsKey.trim()}${WS_MAGIC_GUID}`)
      .digest('base64');

    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${acceptKey}`,
        '\r\n',
      ].join('\r\n'),
    );

    const peer = new RelayPeerSocket(socket, { roomKey, role, deviceId });
    const room = getOrCreateRoom(roomKey);

    if (role === 'host') {
      if (room.host && room.host !== peer) {
        room.host.onClose = null;
        room.host.close(4001, 'Replaced by newer host connection');
      }
      room.host = peer;
    } else {
      const existingClient = room.clients.get(deviceId);
      if (existingClient && existingClient !== peer) {
        existingClient.onClose = null;
        existingClient.close(4001, 'Replaced by newer client connection');
      }
      room.clients.set(deviceId, peer);
    }

    peer.onMessage = (data, isBinary) => {
      room.lastActivityAt = nowFn();
      if (role === 'host') {
        if (isBinary) {
          const dropIfCongested = data.length > 0 && data[0] === 0x01;
          for (const clientPeer of room.clients.values()) {
            clientPeer.sendBinary(data, { dropIfCongested });
          }
          return;
        }
        const text = data.toString('utf8');
        let parsedMsg = null;
        try {
          parsedMsg = JSON.parse(text);
        } catch {
          return;
        }
        if (!parsedMsg || typeof parsedMsg !== 'object') return;
        const target = typeof parsedMsg.to === 'string' ? parsedMsg.to.trim() : '*';
        if (target && target !== '*') {
          const clientPeer = room.clients.get(target);
          if (clientPeer) {
            clientPeer.sendText(text);
          }
        } else {
          for (const clientPeer of room.clients.values()) {
            clientPeer.sendText(text);
          }
        }
      } else {
        // role === 'client'
        if (isBinary) {
          if (room.host) {
            room.host.sendBinary(data);
          }
          return;
        }
        let parsedMsg = null;
        try {
          parsedMsg = JSON.parse(data.toString('utf8'));
        } catch {
          return;
        }
        if (!parsedMsg || typeof parsedMsg !== 'object') return;
        parsedMsg.from = deviceId;
        if (room.host) {
          room.host.sendText(JSON.stringify(parsedMsg));
        }
      }
    };

    peer.onClose = () => {
      if (role === 'host') {
        if (room.host === peer) {
          room.host = null;
        }
      } else {
        if (room.clients.get(deviceId) === peer) {
          room.clients.delete(deviceId);
          if (room.host) {
            room.host.sendText(
              JSON.stringify({
                type: 'DISCONNECT',
                from: deviceId,
                to: room.host.deviceId || '*',
              }),
            );
          }
        }
      }
      if (!room.host && room.clients.size === 0) {
        rooms.delete(roomKey);
      }
    };
  });

  const sweepTimer = setInterval(() => {
    const now = nowFn();
    for (const [key, room] of rooms.entries()) {
      if (room.host) {
        if (!room.host.isAlive) {
          room.host.close(4002, 'Heartbeat timeout');
          room.host = null;
        } else {
          room.host.isAlive = false;
          room.host.sendPing();
        }
      }
      for (const [cid, clientPeer] of room.clients.entries()) {
        if (!clientPeer.isAlive) {
          clientPeer.close(4002, 'Heartbeat timeout');
          room.clients.delete(cid);
        } else {
          clientPeer.isAlive = false;
          clientPeer.sendPing();
        }
      }
      if (!room.host && room.clients.size === 0 && (now - room.lastActivityAt) > idleRoomTtlMs) {
        rooms.delete(key);
      }
    }
  }, heartbeatIntervalMs);
  sweepTimer.unref();

  const originalClose = server.close.bind(server);
  server.close = (cb) => {
    clearInterval(sweepTimer);
    for (const room of rooms.values()) {
      if (room.host) room.host.close(1001, 'Server shutting down');
      for (const clientPeer of room.clients.values()) {
        clientPeer.close(1001, 'Server shutting down');
      }
    }
    rooms.clear();
    return originalClose(cb);
  };

  server.getRelayStats = () => ({
    rooms: rooms.size,
    connections: countConnections(),
  });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 8080;
  const server = createRelayServer();
  server.listen(port, '0.0.0.0', () => {
    console.log(`[kr-listen-relay] listening on 0.0.0.0:${port}`);
  });
}

module.exports = {
  createRelayServer,
  encodeWsFrame,
  normalizeRoomKey,
};
