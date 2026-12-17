/*
 * Naeem Connect relay client: the iPhone (initiator) side of docs/PROTOCOL.md.
 * Uses only the browser's built-in WebCrypto. It has no network code.
 */
(function (root) {
  'use strict';

  const te = new TextEncoder();
  const td = new TextDecoder();
  const subtle = root.crypto && root.crypto.subtle;
  const T = {
    COMMIT: 0x01, PUBLIC: 0x02, REVEAL: 0x03, CONFIRM: 0x04,
    HELLO: 0x10, REPLY: 0x11, FINISH: 0x12, DATA: 0x20, REFUSED: 0x7f
  };
  const POINT = 65;
  const NONCE = 16;
  const MAX_MESSAGE = 64 * 1024;

  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }
  const bytes = (b) => new Uint8Array(b);
  const type = (t) => Uint8Array.of(t);
  const random = (n) => root.crypto.getRandomValues(new Uint8Array(n));
  const sha256 = async (...p) => bytes(await subtle.digest('SHA-256', concat(...p)));

  async function hkdf(baseKey, salt, info, length) {
    return bytes(await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) }, baseKey, length * 8));
  }
  const asHkdfKey = (raw) => subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']);
  const asHmacKey = (raw) =>
    subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  const asGcmKey = (raw, use) => subtle.importKey('raw', raw, 'AES-GCM', false, [use]);

  async function newKeys() {
    const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    return { priv: pair.privateKey, pub: bytes(await subtle.exportKey('raw', pair.publicKey)) };
  }
  async function ecdh(priv, theirs) {
    // importKey rejects points that are not on the curve.
    const pub = await subtle.importKey('raw', theirs, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    return bytes(await subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256));
  }

  class Framer {
    static split(message, pieceSize) {
      if (pieceSize < 2 || !message.length || message.length > MAX_MESSAGE) throw new Error('Cannot frame this message');
      const out = [];
      const room = pieceSize - 1;
      for (let at = 0; at < message.length; at += room) {
        const part = message.subarray(at, at + room);
        const flags = (at === 0 ? 1 : 0) | (at + part.length === message.length ? 2 : 0);
        out.push(concat(type(flags), part));
      }
      return out;
    }
    accept(piece) {
      if (piece.length < 2 || piece[0] & ~3) throw new Error('Malformed Bluetooth frame');
      if (piece[0] & 1) { this.parts = []; this.size = 0; }
      if (!this.parts) throw new Error('Bluetooth frame out of order');
      this.size += piece.length - 1;
      if (this.size > MAX_MESSAGE) throw new Error('Bluetooth message too large');
      this.parts.push(piece.slice(1));
      if (!(piece[0] & 2)) return null;
      const whole = concat(...this.parts);
      this.parts = null;
      return whole;
    }
  }

  /**
   * host = { send(Uint8Array): Promise, savePeer({id, key}), onCompareCode(code),
   *          onPaired(), onSecure(), onMessage(object), onRefused(reason) }
   * peer.key is a non-extractable CryptoKey.
   */
  class RelayClient {
    constructor(host) {
      this.host = host;
      this.state = 'new';
      this.queue = Promise.resolve();
    }

    get secure() { return this.state === 'secure'; }
    close() { this.state = 'closed'; this.sendKey = this.receiveKey = this.confirmKey = null; }

    /** Messages are handled strictly one at a time, in arrival order. */
    receive(message) {
      const run = this.queue.then(() => this._receive(message));
      this.queue = run.catch(() => {});
      return run;
    }

    async startPairing() {
      this._expect(this.state === 'new');
      this.state = 'pair-sent';
      this.keys = await newKeys();
      this.reveal = concat(this.keys.pub, random(NONCE));
      this.commit = await sha256(this.reveal);
      await this.host.send(concat(type(T.COMMIT), this.commit));
    }

    async startSession(peer) {
      this._expect(this.state === 'new');
      this.state = 'session-sent';
      this.peer = peer;
      this.keys = await newKeys();
      this.hello = concat(peer.id, this.keys.pub, random(NONCE));
      await this.host.send(concat(type(T.HELLO), this.hello));
    }

    async acceptCode() {
      this._expect(this.state === 'pair-compare' && !this.accepting);
      this.accepting = true;
      const mac = bytes(await subtle.sign('HMAC', this.confirmKey, concat(te.encode('iphone'), this.transcript)));
      await this.host.send(concat(type(T.CONFIRM), mac));
      // Only now: the session must not start before Android has this confirmation.
      this.userAccepted = true;
      await this._finishPairing();
    }

    async sendJson(value) {
      this._expect(this.secure);
      const run = (this.sending || Promise.resolve()).then(async () => {
        this._expect(this.secure);
        const { header, iv } = this._counterBlock(this.sendCounter++);
        const sealed = bytes(await subtle.encrypt(
          { name: 'AES-GCM', iv, additionalData: header }, this.sendKey, te.encode(JSON.stringify(value))));
        await this.host.send(concat(header, sealed));
      });
      this.sending = run.catch(() => {});
      return run;
    }

    async _receive(message) {
      if (this.state === 'closed') return;
      const body = message.slice(1);
      switch (message[0]) {
        case T.PUBLIC: return this._onPublic(body);
        case T.CONFIRM: return this._onConfirm(body);
        case T.REPLY: return this._onReply(body);
        case T.DATA: return this._onData(message);
        case T.REFUSED:
          this._expect(this.state === 'pair-sent' || this.state === 'session-sent');
          this.close();
          return this.host.onRefused(body[0] === 1 ? 'not-pairing' : 'unknown-peer');
        default: throw new Error('Unknown message type');
      }
    }

    async _onPublic(body) {
      this._expect(this.state === 'pair-sent' && body.length === POINT + NONCE);
      const shared = await asHkdfKey(await ecdh(this.keys.priv, body.slice(0, POINT)));
      this.transcript = await sha256(te.encode('NC1-PAIR'), this.commit, body, this.reveal);
      this.confirmKey = await asHmacKey(await hkdf(shared, this.transcript, 'confirm', 32));
      this.pending = {
        id: await hkdf(shared, this.transcript, 'peer-id', 8),
        key: await asHkdfKey(await hkdf(shared, this.transcript, 'peer-key', 32))
      };
      const h = await sha256(te.encode('NC1-CODE'), this.transcript);
      const code = new DataView(h.buffer).getUint32(0) % 1000000;
      this.state = 'pair-compare';
      this.accepting = this.userAccepted = this.peerAccepted = false;
      await this.host.send(concat(type(T.REVEAL), this.reveal));
      this.host.onCompareCode(String(code).padStart(6, '0'));
    }

    async _onConfirm(mac) {
      this._expect(this.state === 'pair-compare' && !this.peerAccepted);
      await this._verify(mac, 'Pairing confirmation failed');
      this.peerAccepted = true;
      await this._finishPairing();
    }

    async _finishPairing() {
      if (!this.userAccepted || !this.peerAccepted || !this.pending || this.state === 'closed') return;
      const peer = this.pending;
      this.pending = null;
      this.state = 'new';
      await this.host.savePeer(peer);
      await this.host.onPaired(peer);
    }

    async _onReply(body) {
      this._expect(this.state === 'session-sent' && body.length === POINT + NONCE + 32);
      const theirs = body.slice(0, POINT + NONCE);
      this.transcript = await sha256(te.encode('NC1-SESSION'), this.hello, theirs);
      const shared = await ecdh(this.keys.priv, theirs.slice(0, POINT));
      const salt = await sha256(shared, this.transcript);
      const key = this.peer.key;
      this.confirmKey = await asHmacKey(await hkdf(key, salt, 'session-confirm', 32));
      await this._verify(body.slice(POINT + NONCE), 'This is not the paired Android phone');
      this.sendKey = await asGcmKey(await hkdf(key, salt, 'iphone-to-android', 32), 'encrypt');
      this.receiveKey = await asGcmKey(await hkdf(key, salt, 'android-to-iphone', 32), 'decrypt');
      this.sendCounter = this.receiveCounter = 0;
      this.keys = null;
      const mac = bytes(await subtle.sign('HMAC', this.confirmKey, concat(te.encode('iphone'), this.transcript)));
      await this.host.send(concat(type(T.FINISH), mac));
      if (this.state === 'closed') return; // Cancelled while the last message was being sent.
      this.state = 'secure';
      await this.host.onSecure();
    }

    async _onData(message) {
      this._expect(this.secure && message.length >= 25);
      const { header, iv } = this._counterBlock(this.receiveCounter);
      if (!header.every((b, i) => b === message[i])) throw new Error('Message out of order');
      const plain = await subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: header }, this.receiveKey, message.slice(9));
      this.receiveCounter++;
      this.host.onMessage(JSON.parse(td.decode(plain)));
    }

    async _verify(mac, problem) {
      const ok = await subtle.verify('HMAC', this.confirmKey, mac, concat(te.encode('android'), this.transcript));
      if (!ok) throw new Error(problem);
    }

    _counterBlock(counter) {
      const header = new Uint8Array(9);
      header[0] = T.DATA;
      new DataView(header.buffer).setBigUint64(1, BigInt(counter));
      const iv = new Uint8Array(12);
      iv.set(header.subarray(1), 4);
      return { header, iv };
    }

    _expect(ok) { if (!ok) throw new Error('Unexpected message'); }
  }

  root.NaeemRelay = { RelayClient, Framer };
})(globalThis);
