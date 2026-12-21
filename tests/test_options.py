#!/usr/bin/env python3
"""Options API test: load libnostrc through ctypes (the FFI
surface) and open relays with nostrc_open_options().
Covers identity_key_hex, public_url, admins_csv, min_pow,
name/description/icon_url/contact in NIP-11, and
private_events 0 (serve without AUTH) vs 1 (default gate).
Linux/macOS shared library; run from the repo root after
building: python3 tests/test_options.py"""
import base64, ctypes, hashlib, json, os, sys, tempfile
import threading, time, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_relay import WS, sign

LIB = os.environ.get('NOSTRC_LIB', './build/libnostrc.so')
PORT = 17937


class Threads(ctypes.Structure):
    _fields_ = [('net_threads', ctypes.c_int),
                ('verify_threads', ctypes.c_int),
                ('write_threads', ctypes.c_int),
                ('query_threads', ctypes.c_int),
                ('fanout_threads', ctypes.c_int)]


class Options(ctypes.Structure):
    _fields_ = [('threads', Threads),
                ('identity_key_hex', ctypes.c_char_p),
                ('public_url', ctypes.c_char_p),
                ('admins_csv', ctypes.c_char_p),
                ('min_pow', ctypes.c_int),
                ('name', ctypes.c_char_p),
                ('description', ctypes.c_char_p),
                ('icon_url', ctypes.c_char_p),
                ('contact', ctypes.c_char_p),
                ('private_events', ctypes.c_int)]


lib = ctypes.CDLL(os.path.abspath(LIB))
lib.nostrc_open_options.restype = ctypes.c_void_p
lib.nostrc_open_options.argtypes = [ctypes.c_char_p, ctypes.c_int,
                                    ctypes.POINTER(Options)]
lib.nostrc_serve.argtypes = [ctypes.c_void_p]
lib.nostrc_stop.argtypes = [ctypes.c_void_p]
lib.nostrc_close.argtypes = [ctypes.c_void_p]

checks = 0
def check(cond, name):
    global checks
    checks += 1
    if not cond:
        raise AssertionError(name)
    print('ok', name)


def pub_of(sk):
    return sign(sk, b'\x00' * 32)[0].hex()


def make_event(sk, kind, content, tags=None, created=None, pow_bits=0):
    created = created or int(time.time())
    tags = list(tags or [])
    pub = pub_of(sk)
    nonce = 0
    while True:
        t = tags + ([['nonce', str(nonce), str(pow_bits)]]
                    if pow_bits else [])
        ser = json.dumps([0, pub, created, kind, t, content],
                         separators=(',', ':'), ensure_ascii=False)
        eid = hashlib.sha256(ser.encode()).digest()
        if not pow_bits:
            break
        bits = 0
        for b in eid:
            if b == 0:
                bits += 8
            else:
                bits += 8 - b.bit_length()
                break
        if bits >= pow_bits:
            tags = t
            break
        nonce += 1
    _, sig = sign(sk, eid)
    return {'id': eid.hex(), 'pubkey': pub, 'created_at': created,
            'kind': kind, 'tags': tags, 'content': content,
            'sig': sig.hex()}


class Relay:
    def __init__(self, options):
        self.dir = tempfile.mkdtemp(prefix='nostrc-options-')
        self.r = lib.nostrc_open_options(
            self.dir.encode(), PORT, ctypes.byref(options))
        assert self.r, 'nostrc_open_options returned NULL'
        self.thread = threading.Thread(
            target=lib.nostrc_serve, args=(self.r,), daemon=True)
        self.thread.start()
        for _ in range(100):
            try:
                self.info = json.loads(urllib.request.urlopen(
                    f'http://127.0.0.1:{PORT}/', timeout=1).read())
                return
            except Exception:
                time.sleep(0.05)
        raise AssertionError('relay did not come up')

    def close(self):
        lib.nostrc_stop(self.r)
        self.thread.join(timeout=10)
        lib.nostrc_close(self.r)


def rpc(sk, url):
    body = json.dumps({'method': 'supportedmethods',
                       'params': []}).encode()
    ev = make_event(sk, 27235, '', [
        ['u', url], ['method', 'POST'],
        ['payload', hashlib.sha256(body).hexdigest()]])
    req = urllib.request.Request(
        f'http://127.0.0.1:{PORT}/', data=body, method='POST',
        headers={'Content-Type': 'application/nostr+json+rpc',
                 'Authorization': 'Nostr ' + base64.b64encode(
                     json.dumps(ev).encode()).decode()})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def main():
    identity_sk = hashlib.sha256(b'options-identity').digest()
    admin_sk = hashlib.sha256(b'options-admin').digest()
    user_sk = hashlib.sha256(b'options-user').digest()

    # Invalid options fail the open instead of falling back.
    bad = Options(private_events=1, identity_key_hex=b'xyz')
    check(lib.nostrc_open_options(b'/tmp/nostrc-bad', PORT,
                                  ctypes.byref(bad)) is None,
          'invalid identity_key_hex rejected')
    bad = Options(private_events=1, admins_csv=b'nothex')
    check(lib.nostrc_open_options(b'/tmp/nostrc-bad', PORT,
                                  ctypes.byref(bad)) is None,
          'invalid admins_csv rejected')
    bad = Options(private_events=1,
                  identity_key_hex=b'00' * 32)
    check(lib.nostrc_open_options(b'/tmp/nostrc-bad', PORT,
                                  ctypes.byref(bad)) is None,
          'zero identity key rejected')

    # Full options: private gate off, min_pow 8.
    relay = Relay(Options(
        identity_key_hex=identity_sk.hex().encode(),
        public_url=b'wss://relay.example.com',
        admins_csv=pub_of(admin_sk).encode(),
        min_pow=8,
        name=b'Options Relay',
        description=b'opened through FFI options',
        icon_url=b'https://example.com/icon.png',
        contact=b'admin@example.com',
        private_events=0))
    try:
        info = relay.info
        check(info['name'] == 'Options Relay', 'NIP-11 name')
        check(info['description'] == 'opened through FFI options',
              'NIP-11 description')
        check(info['icon'] == 'https://example.com/icon.png',
              'NIP-11 icon')
        check(info['contact'] == 'admin@example.com',
              'NIP-11 contact')
        check(info['pubkey'] == pub_of(identity_sk) and
              info['self'] == pub_of(identity_sk),
              'NIP-11 pubkey is the identity_key_hex key')
        check(info['limitation']['min_pow_difficulty'] == 8,
              'NIP-11 min_pow_difficulty')

        ws = WS(PORT)
        plain = make_event(user_sk, 1, 'no pow')
        ws.send(['EVENT', plain])
        r = ws.recv()
        check(r[2] is False and r[3].startswith('pow:'),
              'min_pow rejects unmined event')
        mined = make_event(user_sk, 1, 'mined', pow_bits=8)
        ws.send(['EVENT', mined])
        r = ws.recv()
        check(r[2] is True, 'mined event accepted')

        # private_events=0: app data publishes and is
        # served with no AUTH at all.
        app = make_event(user_sk, 30078, 'secret-ish',
                         [['d', 'opts']], pow_bits=8)
        ws.send(['EVENT', app])
        r = ws.recv()
        check(r[2] is True, 'private kind published without AUTH')
        ws2 = WS(PORT)
        ws2.send(['REQ', 'p1', {'kinds': [30078]}])
        got = []
        while True:
            r = ws2.recv()
            if r[0] == 'EOSE':
                break
            got.append(r)
        check(len(got) == 1 and got[0][2]['id'] == app['id'],
              'private kind served without AUTH')
        ws2.send(['COUNT', 'p2', {'kinds': [30078]}])
        r = ws2.recv()
        check(r[0] == 'COUNT' and r[2]['count'] == 1,
              'private kind counted without AUTH')

        # admins_csv + public_url: the NIP-98 token names
        # the public URL authority, not the Host header.
        status, body = rpc(admin_sk, 'https://relay.example.com/')
        check(status == 200 and 'supportedmethods' in
              body['result'], 'admin RPC via public_url')
        status, _ = rpc(user_sk, 'https://relay.example.com/')
        check(status == 401, 'non-admin RPC rejected')

        # public_url: a vanish naming this relay applies.
        vanish = make_event(
            user_sk, 62, '',
            [['relay', 'wss://relay.example.com']],
            created=mined['created_at'] + 60, pow_bits=8)
        ws.send(['EVENT', vanish])
        r = ws.recv()
        check(r[2] is True, 'vanish accepted')
        ws2.send(['COUNT', 'v1', {'kinds': [1],
                                  'authors': [pub_of(user_sk)]}])
        r = ws2.recv()
        check(r[2]['count'] == 0, 'vanish by public_url deletes')
    finally:
        relay.close()

    # Default gate intact: private_events=1, no min_pow.
    relay = Relay(Options(private_events=1))
    try:
        info = relay.info
        check(info['name'] == 'nostr+c', 'default NIP-11 name')
        check('contact' not in info, 'no contact by default')
        check(info['limitation']['min_pow_difficulty'] == 0,
              'no min_pow by default')
        ws = WS(PORT)
        app = make_event(user_sk, 30078, 'gated', [['d', 'opts']])
        ws.send(['EVENT', app])
        r = ws.recv()
        check(r[0] == 'AUTH', 'private publish asks AUTH')
        r = ws.recv()
        check(r[2] is False and
              r[3].startswith('auth-required:'),
              'private publish rejected unauthenticated')
        ws.send(['REQ', 'p1', {'kinds': [30078]}])
        r = ws.recv()
        check(r[0] == 'AUTH', 'private REQ asks AUTH')
        r = ws.recv()
        check(r[0] == 'CLOSED' and
              r[2].startswith('auth-required:'),
              'private REQ closed auth-required')
    finally:
        relay.close()
    print(f'options: {checks} checks passed')


if __name__ == '__main__':
    main()
