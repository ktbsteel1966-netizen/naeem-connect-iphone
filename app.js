'use strict';
/* Naeem Connect - iPhone companion. Needs a browser with Web Bluetooth (Safari has none). */
const { RelayClient, Framer } = window.NaeemRelay;
const SERVICE = '8b1f4c60-5a3e-4d0c-9d57-6e61656d0001';
const RX = '8b1f4c60-5a3e-4d0c-9d57-6e61656d0002';
const TX = '8b1f4c60-5a3e-4d0c-9d57-6e61656d0003';
const FRAME = 20; // Fits every Bluetooth LE link, whatever MTU was agreed.
const PING_EVERY = 15000;
const MAX_RETRIES = 3;
const SECURITY_LIMIT = 25000;
const LOW_BATTERY = 20;
const $ = (id) => document.getElementById(id);

// ---- Pairing key: a non-extractable CryptoKey in this browser's IndexedDB ----

function store(mode, work) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('naeem-connect', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('peer');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction('peer', mode);
      let request;
      try { request = work(tx.objectStore('peer')); } catch (e) { open.result.close(); reject(e); return; }
      tx.oncomplete = () => { open.result.close(); resolve(request.result); };
      tx.onerror = tx.onabort = () => { open.result.close(); reject(tx.error); };
    };
  });
}
let peerNow = null; // Also kept in memory, so a browser that refuses storage can still connect.
let notSaved = false;
const loadPeer = async () => peerNow || store('readonly', (s) => s.get('android')).catch(() => undefined);
async function savePeer(p) {
  peerNow = p;
  notSaved = false;
  try { await store('readwrite', (s) => s.put(p, 'android')); } catch { notSaved = true; }
}
async function forgetPeer() {
  peerNow = null;
  await store('readwrite', (s) => s.delete('android')).catch(() => {});
}

// ---- Connection ----

let device = null;
let client = null;
let link = 0; // Increases with every attempt, so late events of an old link are ignored.
let wanted = false;
let retries = 0;
let pairAgain = false; // Set by the user's next step, never by a message from the other side.
let retryTimer;
let pingTimer;
let securityTimer;
let onDropped = () => {};
const listening = new WeakSet(); // Phones whose disconnect event is already handled.
let nextId = 1;
const waiting = new Map();

function setStatus(title, info, live = false) {
  $('connection').textContent = title;
  $('connectionInfo').textContent = info;
  $('badge').textContent = live ? '● CONNECTED' : wanted ? '● WAITING' : '● OFFLINE';
  $('badge').className = live ? 'live' : 'copper';
  $('connectButton').textContent = wanted ? (live ? 'Disconnect' : 'Cancel') : 'Connect';
  $('comparePanel').hidden = true;
  for (const id of ['dial', 'sendSms', 'refreshSms', 'loadContacts']) $(id).disabled = !live;
  if (!live) $('callPanel').hidden = true;
}
function notice(text) {
  $('notice').textContent = text || '';
  $('notice').hidden = !text;
}

async function choose() {
  notice('');
  if (!navigator.bluetooth) {
    notice('This browser cannot use Bluetooth. Safari and Chrome on iPhone do not support it. Open this page in the Bluefy app.');
    return;
  }
  if (!window.isSecureContext || !window.crypto || !crypto.subtle) {
    notice('This page must be opened from an address that starts with https://');
    return;
  }
  try {
    device = await navigator.bluetooth.requestDevice({ filters: [{ services: [SERVICE] }] });
  } catch (e) {
    // Bluefy reports "cancelled", "nothing found" and "no permission" with the same error.
    notice(e.name === 'NotFoundError'
      ? 'No phone was chosen. If the list was empty: check that Naeem Connect on Android says "Waiting for iPhone", and that iPhone Settings > Privacy & Security > Bluetooth is on for Bluefy.'
      : 'Could not search: ' + e.message);
    return;
  }
  if (!listening.has(device)) {
    listening.add(device);
    device.addEventListener('gattserverdisconnected', () => onDropped());
  }
  wanted = true;
  retries = 0;
  open();
}

async function open() {
  const mine = ++link;
  const current = () => mine === link && wanted;
  clearTimeout(retryTimer);
  setStatus('Connecting', device.name || 'Android phone');
  try {
    onDropped = () => { if (current()) lost('The Bluetooth link was lost'); };
    const server = await withLimit(device.gatt.connect(), 10000, 'The Android phone did not answer');
    const service = await server.getPrimaryService(SERVICE);
    const rx = await service.getCharacteristic(RX);
    const tx = await service.getCharacteristic(TX);
    if (!current()) return;

    let writes = Promise.resolve();
    const framer = new Framer();
    const fail = (e) => { if (current()) lost(e.message || 'Security check failed'); };
    const session = new RelayClient({
      send: (message) => {
        writes = writes.then(async () => {
          for (const piece of Framer.split(message, FRAME)) {
            if (rx.writeValueWithResponse) await rx.writeValueWithResponse(piece);
            else await rx.writeValue(piece);
          }
        });
        return writes;
      },
      savePeer,
      onCompareCode: (code) => {
        clearTimeout(securityTimer); // People need time here. Android closes pairing after 2 minutes.
        setStatus('Compare Codes', 'Check both phones');
        $('compareCode').textContent = code;
        $('comparePanel').hidden = false;
      },
      onPaired: (peer) => {
        setStatus('Securing', 'Paired. Starting the encrypted connection.');
        watchSecurity(current);
        return session.startSession(peer);
      },
      onSecure: () => { pairAgain = false; if (current()) connected(); },
      onMessage,
      onRefused: (reason) => {
        stop();
        if (reason === 'unknown-peer') {
          pairAgain = true;
          notice('The Android phone does not know this iPhone. If you removed it there, tap "Pair a new iPhone" on Android, then Connect here.');
        } else {
          pairAgain = false; // A saved pairing, if there is one, is tried again next time.
          notice('The Android phone is not in pairing mode. On Android, tap "Pair a new iPhone", then tap Connect here.');
        }
      }
    });
    client = session;
    tx.addEventListener('characteristicvaluechanged', (e) => {
      if (!current()) return;
      try {
        const v = e.target.value;
        const message = framer.accept(new Uint8Array(v.buffer, v.byteOffset, v.byteLength).slice());
        if (message) session.receive(message).catch(fail);
      } catch (problem) { fail(problem); }
    });
    await tx.startNotifications();
    if (!current()) return;
    setStatus('Securing', 'Checking the Android phone');
    watchSecurity(current);
    const peer = pairAgain ? undefined : await loadPeer();
    if (peer) await session.startSession(peer); else await session.startPairing();
  } catch (e) {
    if (current()) lost(e.message || 'Could not connect');
  }
}

function withLimit(promise, ms, text) {
  let timer;
  return Promise.race([promise, new Promise((_, no) => { timer = setTimeout(() => no(new Error(text)), ms); })])
    .finally(() => clearTimeout(timer));
}

/** Gives up if the Android phone goes silent before the link is secure. */
function watchSecurity(current) {
  clearTimeout(securityTimer);
  securityTimer = setTimeout(() => { if (current() && !(client && client.secure)) lost('The security check was not completed'); }, SECURITY_LIMIT);
}

function cleanUp() {
  link++;
  clearTimeout(securityTimer);
  clearInterval(pingTimer);
  clearTimeout(retryTimer);
  if (client) client.close();
  client = null;
  for (const w of waiting.values()) w.no(new Error('The connection was lost. Check the Android phone before trying again.'));
  waiting.clear();
  try { if (device && device.gatt.connected) device.gatt.disconnect(); } catch { /* already gone */ }
}
function stop() {
  wanted = false;
  cleanUp();
  setStatus('Not Connected', 'Tap Connect when Naeem Connect is running on the Android phone');
}
function lost(reason) {
  cleanUp();
  if (retries >= MAX_RETRIES) {
    stop();
    // Android changes its Bluetooth address, and then only a new search can find it. Browsers allow
    // a search only after a tap.
    notice(reason + '. Tap Connect and choose the Android phone again.');
    return;
  }
  const wait = 1000 * 2 ** retries++;
  setStatus('Reconnecting', `${reason}. Attempt ${retries} of ${MAX_RETRIES}.`);
  retryTimer = setTimeout(open, wait);
}

async function connected() {
  retries = 0;
  clearTimeout(securityTimer);
  setStatus(device.name || 'Android phone', 'Encrypted Bluetooth link', true);
  pingTimer = setInterval(() => request('ping').then(paintStatus, () => {}), PING_EVERY);
  try {
    paintStatus(await request('hello', { name: myName() }));
    if (notSaved) notice('Connected. This browser could not save the pairing, so a new code is needed next time.');
  } catch { /* the link handler reports it */ }
}

function request(m, p = {}, limit = 20000) {
  if (!client || !client.secure) return Promise.reject(new Error('Not connected'));
  const id = nextId++;
  const mine = link;
  const answer = new Promise((yes, no) => waiting.set(id, { yes, no }));
  client.sendJson({ id, m, p }).catch((e) => { const w = waiting.get(id); if (w) w.no(e); });
  return withLimit(answer, limit, 'The Android phone did not answer')
    .catch((e) => {
      // A missed ping means the link is dead even if iOS has not noticed yet.
      if (m === 'ping' && mine === link && wanted) lost('The Android phone stopped answering');
      throw e;
    })
    .finally(() => waiting.delete(id));
}

function onMessage(o) {
  if (o.id) {
    const w = waiting.get(o.id);
    if (w) { if (o.ok) w.yes(o.r); else w.no(new Error(o.e)); }
  } else if (o.ev === 'sms') {
    $('inbox').prepend(messageCard(o.d));
    notice('New SMS from ' + o.d.address);
  } else if (o.ev === 'call') {
    paintCall(o.d);
  } else if (o.ev === 'status') {
    paintStatus(o.d);
  }
}

// ---- Screens ----

const myName = () => $('myName').value.trim() || 'iPhone';
function el(tag, text, className) {
  const e = document.createElement(tag);
  e.textContent = text;
  if (className) e.className = className;
  return e;
}
function messageCard(m) {
  const item = document.createElement('div');
  item.className = 'message';
  item.append(el('b', (m.sent ? 'To: ' : '') + m.address), el('p', m.body, 'muted'), el('small', new Date(m.date).toLocaleString()));
  return item;
}
let warned = false;
function paintStatus(s) {
  const low = s.battery >= 0 && s.battery <= LOW_BATTERY && !s.charging;
  if (low && !warned) notice('The Android phone battery is at ' + s.battery + '%.');
  warned = low;
  $('sound').textContent = s.headset ? 'Headset connected to Android' : 'Android phone';
  $('phone').textContent = s.phone;
  $('network').textContent = s.sim ? s.network || 'Searching' : 'No SIM';
  $('signal').textContent = s.bars < 0 ? '--' : s.bars + ' of 4';
  $('battery').textContent = s.battery < 0 ? '--' : s.battery + '%' + (s.charging ? ', charging' : '');
}
function paintCall(d) {
  const idle = d.state === 'IDLE';
  $('callPanel').hidden = idle;
  if (idle) { $('callNumber').textContent = ''; return; }
  $('callTitle').textContent = d.state === 'RINGING' ? 'INCOMING CALL' : 'CALL IN PROGRESS';
  if (d.number || !$('callNumber').textContent) $('callNumber').textContent = d.number || 'Number not shared';
  $('callAnswer').hidden = d.state !== 'RINGING';
}
async function act(button, work) {
  notice('');
  button.disabled = true;
  try { await work(); } catch (e) { notice(e.message); }
  button.disabled = !(client && client.secure) && !button.closest('#callPanel');
}
const refresh = () => act($('refreshSms'), async () => {
  const rows = await request('sms.list');
  $('inbox').replaceChildren(...(rows.length ? rows.map(messageCard) : [el('p', 'No messages', 'muted')]));
});
const findContacts = () => act($('loadContacts'), async () => {
  const rows = await request('contacts.list', { q: $('contactSearch').value });
  $('contactList').replaceChildren(...rows.map((c) => {
    const item = document.createElement('button');
    item.className = 'contact person full';
    item.style.textAlign = 'left';
    const info = document.createElement('div');
    info.append(el('b', c.name), el('div', c.number, 'muted'));
    item.append(el('div', (c.name.charAt(0) || '?').toUpperCase(), 'avatar'), info);
    item.onclick = () => { $('number').value = c.number; $('smsNumber').value = c.number; notice(c.name + ' is ready in Call and SMS.'); };
    return item;
  }));
});

document.querySelectorAll('[data-screen]').forEach((b) => { b.onclick = () => {
  document.querySelectorAll('.screen').forEach((x) => x.classList.toggle('active', x.id === b.dataset.screen));
  document.querySelectorAll('.nav button').forEach((x) => x.classList.toggle('active', x === b));
  if (b.dataset.screen === 'messages' && client && client.secure) refresh();
}; });
document.querySelectorAll('[data-key]').forEach((b) => { b.onclick = () => { $('number').value += b.dataset.key; }; });
$('erase').onclick = () => { $('number').value = $('number').value.slice(0, -1); };
$('connectButton').onclick = () => { if (wanted) stop(); else choose(); };
$('codeYes').onclick = () => {
  setStatus('Securing', 'Now confirm on the Android phone');
  client.acceptCode().catch((e) => lost(e.message));
};
$('codeNo').onclick = () => { stop(); notice('Pairing was cancelled because the codes did not match.'); };
$('refreshSms').onclick = refresh;
$('loadContacts').onclick = findContacts;
$('dial').onclick = () => {
  const to = $('number').value;
  if (!to) { notice('Enter a phone number'); return; }
  if (confirm('Call ' + to + ' from the Android SIM? You will hear and speak on the Android phone.')) {
    act($('dial'), () => request('call.dial', { to }).then(() => notice('Android was asked to start the call.')));
  }
};
$('sendSms').onclick = () => {
  const to = $('smsNumber').value;
  const text = $('smsText').value;
  if (!to || !text) { notice('Enter number and message'); return; }
  if (!confirm('Send this SMS to ' + to + ' from the Android SIM? Normal charges apply.')) return;
  act($('sendSms'), async () => {
    await request('sms.send', { to, text }, 70000);
    $('smsText').value = '';
    notice('SMS accepted by the mobile network.');
  });
};
$('callAnswer').onclick = () => act($('callAnswer'), () => request('call.answer'));
$('callEnd').onclick = () => act($('callEnd'), () => request('call.end'));
$('forget').onclick = async () => {
  if (!confirm('Remove the pairing from this iPhone?')) return;
  stop();
  await forgetPeer();
  notice('Pairing removed from this iPhone.');
};
try { $('myName').value = localStorage.getItem('name') || ''; } catch { /* private mode */ }
$('myName').onchange = () => { try { localStorage.setItem('name', $('myName').value.trim()); } catch { /* private mode */ } };
stop();
if (!window.isSecureContext) notice('This page must be opened from an address that starts with https://');
else if (!navigator.bluetooth) notice('This browser cannot use Bluetooth. Open this page in the Bluefy app on the iPhone.');
