#!/usr/bin/env python3
"""Integration test: real WebSocket against ./build/nostrc.
Signs events with a pure-Python BIP-340 signer."""
import base64, hashlib, json, os, socket, struct, subprocess
import sys, tempfile, time, urllib.request

# --- BIP-340 signing (test only) ---
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and a[1] != b[1]: return None
    if a == b:
        l = (3 * a[0] * a[0]) * pow(2 * a[1], P - 2, P) % P
    else:
        l = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)
def mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = add(r, pt)
        pt = add(pt, pt); k >>= 1
    return r
def tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()
def sign(sk, msg32):
    d = int.from_bytes(sk, 'big')
    pub = mul(d)
    if pub[1] & 1: d = N - d
    aux = b'\x00' * 32
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, 'big'),
                                    tagged('BIP0340/aux', aux)))
    k = int.from_bytes(tagged('BIP0340/nonce',
                       t + pub[0].to_bytes(32, 'big') + msg32), 'big') % N
    R = mul(k)
    if R[1] & 1: k = N - k
    e = int.from_bytes(tagged('BIP0340/challenge',
                       R[0].to_bytes(32, 'big') +
                       pub[0].to_bytes(32, 'big') + msg32), 'big') % N
    return pub[0].to_bytes(32, 'big'), \
        R[0].to_bytes(32, 'big') + ((k + e * d) % N).to_bytes(32, 'big')

SK = hashlib.sha256(b'nostrc-test-key').digest()
def make_event(kind, content, tags=None, created=None):
    created = created or int(time.time())
    tags = tags or []
    pub, _ = sign(SK, b'\x00' * 32)
    ser = json.dumps([0, pub.hex(), created, kind, tags, content],
                     separators=(',', ':'), ensure_ascii=False)
    eid = hashlib.sha256(ser.encode()).digest()
    _, sig = sign(SK, eid)
    return {"id": eid.hex(), "pubkey": pub.hex(), "created_at": created,
            "kind": kind, "tags": tags, "content": content,
            "sig": sig.hex()}

# --- minimal WebSocket client ---
class WS:
    def __init__(self, port):
        self.sock = socket.create_connection(('127.0.0.1', port))
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((
            f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        resp = b''
        while b'\r\n\r\n' not in resp:
            resp += self.sock.recv(4096)
        assert b'101' in resp.split(b'\r\n')[0], resp
        self.buf = resp.split(b'\r\n\r\n', 1)[1]
        self.challenge = None
    def send(self, obj):
        data = json.dumps(obj).encode()
        mask = os.urandom(4)
        hdr = bytearray([0x81])
        if len(data) < 126: hdr.append(0x80 | len(data))
        elif len(data) < 65536:
            hdr.append(0x80 | 126); hdr += struct.pack('>H', len(data))
        else:
            hdr.append(0x80 | 127); hdr += struct.pack('>Q', len(data))
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        self.sock.sendall(bytes(hdr) + mask + masked)
    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk: raise ConnectionError('closed')
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out
    def recv(self):
        while True:
            h = self._read(2)
            opcode, ln = h[0] & 0x0f, h[1] & 0x7f
            if ln == 126: ln = struct.unpack('>H', self._read(2))[0]
            elif ln == 127: ln = struct.unpack('>Q', self._read(8))[0]
            payload = self._read(ln) if ln else b''
            if opcode == 9: continue
            if opcode == 8: raise ConnectionError('close frame')
            msg = json.loads(payload)
            if msg[0] == 'AUTH':  # challenge on connect (NIP-42)
                self.challenge = msg[1]
                continue
            return msg

def main():
    port = 17931
    datadir = tempfile.mkdtemp(prefix='nostrc-it-')
    env = dict(os.environ, NOSTRC_URL='wss://relay.example:8443')
    proc = subprocess.Popen([os.environ.get('NOSTRC_BIN','./build/nostrc'), str(port), datadir],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    checks = 0
    def check(cond, name):
        nonlocal checks
        checks += 1
        if not cond:
            raise AssertionError(name)
        print('ok', name)
    try:
        for _ in range(100):
            try:
                info = json.loads(urllib.request.urlopen(
                    f'http://127.0.0.1:{port}/', timeout=1).read())
                break
            except Exception:
                time.sleep(0.05)
        check(info['supported_nips'] ==
              [1,2,3,4,5,7,8,9,10,11,12,13,14,15,16,17,18,20,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,42,43,45,46,47,48,50,51,52,53,54,55,56,57,58,59,60,61,62,64,65,66,67,68,69,70,71,72,73,75,77,78,82,84,85,86,87,88,89,90,92,94,96,98,99],
              'NIP-11 declares the implemented NIPs')
        check(info['supported_nip_extensions'] ==
              ['5A','7D','A0','A3','A4','B0','B7','C0','C7',
               'CC','CD','F4'],
              'NIP-11 declares the lettered extensions')
        ws = WS(port)
        ws.send(['REQ', 'warm', {'limit': 0}]); ws.recv(); ws.send(['CLOSE', 'warm'])
        check(ws.challenge, 'AUTH challenge on connect (NIP-42)')
        # Complete handshake, auditor style: relay tag is the
        # connection URL, with or without the public port.
        # Fresh connection so later unauthenticated checks on
        # ws stay unauthenticated.
        wa = WS(port)
        wa.send(['COUNT', 'c', {}]); wa.recv()
        for relay in ('wss://relay.example:8443',
                      'wss://relay.example:8443/',
                      'wss://relay.example'):
            ev = make_event(22242, '', [['relay', relay],
                                        ['challenge', wa.challenge]])
            wa.send(['AUTH', ev]); r = wa.recv()
            check(r[0] == 'OK' and r[2] is True,
                  f'AUTH handshake accepted: {relay}')
        ev = make_event(22242, '', [['relay', 'wss://other.example'],
                                    ['challenge', wa.challenge]])
        wa.send(['AUTH', ev]); r = wa.recv()
        check(r[0] == 'OK' and r[2] is False,
              'AUTH wrong relay rejected')
        ev = make_event(22242, '', [['relay', 'wss://relay.example:8443'],
                                    ['challenge', 'INVALID']])
        wa.send(['AUTH', ev]); r = wa.recv()
        check(r[0] == 'OK' and r[2] is False,
              'AUTH wrong challenge rejected')
        wa.sock.close()
        e1 = make_event(1, 'hola', [['t', 'bitcoin']])
        ws.send(['EVENT', e1])
        r = ws.recv(); check(r[0] == 'OK' and r[2] is True, 'EVENT kind1 OK')
        ws.send(['EVENT', e1])
        r = ws.recv(); check(r[2] is True and 'duplicate' in r[3],
                             'duplicate OK')
        bad = dict(e1); bad['content'] = 'tampered'
        ws.send(['EVENT', bad])
        r = ws.recv(); check(r[2] is False, 'tampered rejected')
        e2 = make_event(1, 'segunda', [['t', 'bitcoin']],
                        created=e1['created_at'] + 10)
        ws.send(['EVENT', e2]); ws.recv()
        # REQ latest by kind
        ws.send(['REQ', 's1', {'kinds': [1], 'limit': 10}])
        got = []
        while True:
            r = ws.recv()
            if r[0] == 'EOSE': break
            got.append(r[2]['id'])
        check(got == [e2['id'], e1['id']], 'REQ newest first')
        # tag filter
        ws.send(['REQ', 's2', {'#t': ['bitcoin']}])
        n = 0
        while True:
            r = ws.recv()
            if r[0] == 'EOSE': break
            n += 1
        check(n == 2, 'REQ #t filter')
        ws.send(['CLOSE', 's2'])
        # COUNT
        ws.send(['COUNT', 'c1', {'kinds': [1]}])
        r = ws.recv(); check(r[2]['count'] == 2, 'COUNT kinds=2')
        ws.send(['COUNT', 'c2', {'#t': ['bitcoin']}])
        r = ws.recv(); check(r[2]['count'] == 2, 'COUNT #t=2')
        # fanout on s1
        e3 = make_event(1, 'en vivo', created=e1['created_at'] + 20)
        ws2 = WS(port)
        ws2.send(['EVENT', e3]); ws2.recv()
        r = ws.recv()
        check(r[0] == 'EVENT' and r[1] == 's1' and r[2]['id'] == e3['id'],
              'fanout to subscriber')
        # protected (NIP-70)
        ep = make_event(1, 'protegido', [['-']])
        ws.send(['EVENT', ep])
        r = ws.recv()
        check(r[2] is False and r[3].startswith('auth-required:'),
              'protected rejected unauthenticated')
        # gift wrap without p (NIP-59)
        eg = make_event(1059, 'wrap')
        ws.send(['EVENT', eg])
        r = ws.recv(); check(r[2] is False, 'gift wrap without p rejected')
        # expiration in the past (NIP-40)
        ex = make_event(1, 'vencido',
                        [['expiration', str(int(time.time()) - 10)]])
        ws.send(['EVENT', ex])
        r = ws.recv(); check(r[2] is False, 'expired rejected')
        # replaceable (kind 0): newer wins
        m1 = make_event(0, '{"name":"a"}', created=e1['created_at'])
        m2 = make_event(0, '{"name":"b"}', created=e1['created_at'] + 5)
        ws.send(['EVENT', m1]); ws.recv()
        ws.send(['EVENT', m2]); ws.recv()
        ws.send(['COUNT', 'c3', {'kinds': [0]}])
        r = ws.recv(); check(r[2]['count'] == 1, 'replaceable keeps one')
        # deletion (NIP-09)
        dele = make_event(5, '', [['e', e1['id']]],
                          created=e1['created_at'] + 30)
        ws.send(['EVENT', dele]); r = ws.recv()
        check(r[2] is True, 'deletion OK')
        ws.send(['COUNT', 'c4', {'ids': [e1['id']]}])
        r = ws.recv(); check(r[2]['count'] == 0, 'deleted event gone')
        # NIP-65 relay list: valid, replaceable, markers kept
        rl1 = make_event(10002, '', [['r', 'wss://relay.example.com'],
                                     ['r', 'wss://read.example.com', 'read'],
                                     ['r', 'wss://write.example.com', 'write']],
                         created=e1['created_at'] + 40)
        ws.send(['EVENT', rl1]); r = ws.recv()
        check(r[2] is True, 'NIP-65 relay list OK')
        rl2 = make_event(10002, '', [['r', 'wss://other.example.com']],
                         created=e1['created_at'] + 50)
        ws.send(['EVENT', rl2]); ws.recv()
        ws.send(['COUNT', 'c65', {'kinds': [10002]}])
        r = ws.recv(); check(r[2]['count'] == 1,
                             'NIP-65 replaceable keeps one')
        rl_bad = make_event(10002, '',
                            [['r', 'wss://relay.example.com', 'both']],
                            created=e1['created_at'] + 60)
        ws.send(['EVENT', rl_bad]); r = ws.recv()
        check(r[2] is False, 'NIP-65 bad marker rejected')
        # NIP-66 monitor announcement + discovery
        mon = make_event(10166, '', [['frequency', '3600'],
                                     ['timeout', '5000', 'open'],
                                     ['c', 'open'], ['c', 'nip11']],
                         created=e1['created_at'] + 40)
        ws.send(['EVENT', mon]); r = ws.recv()
        check(r[2] is True, 'NIP-66 monitor announcement OK')
        disc1 = make_event(30166, '{}',
                           [['d', 'wss://relay.example.com'],
                            ['rtt-open', '120'], ['n', 'clearnet'],
                            ['N', '65'], ['N', '66'], ['R', '!auth']],
                           created=e1['created_at'] + 40)
        ws.send(['EVENT', disc1]); r = ws.recv()
        check(r[2] is True, 'NIP-66 discovery OK')
        disc2 = make_event(30166, '{}',
                           [['d', 'wss://relay.example.com'],
                            ['rtt-open', '90'], ['n', 'clearnet']],
                           created=e1['created_at'] + 50)
        ws.send(['EVENT', disc2]); ws.recv()
        ws.send(['REQ', 'd66', {'kinds': [30166],
                                '#d': ['wss://relay.example.com']}])
        got = []
        while True:
            r = ws.recv()
            if r[0] == 'EOSE': break
            got.append(r[2]['id'])
        check(got == [disc2['id']],
              'NIP-66 addressable keeps newest per relay')
        ws.send(['CLOSE', 'd66'])
        disc_bad = make_event(30166, '', [['n', 'clearnet']],
                              created=e1['created_at'] + 60)
        ws.send(['EVENT', disc_bad]); r = ws.recv()
        check(r[2] is False, 'NIP-66 discovery without d rejected')
        # negentropy: same set -> Skip
        ws.send(['REQ', 'all', {'limit': 5000}])
        ids = []
        while True:
            r = ws.recv()
            if r[0] == 'EOSE': break
            ids.append(bytes.fromhex(r[2]['id']))
        total = sum(int.from_bytes(i, 'little') for i in ids) % (1 << 256)
        fp = hashlib.sha256(total.to_bytes(32, 'little') +
                            bytes([len(ids)])).digest()[:16]
        msg = bytes([0x61, 0, 0, 1]) + fp
        ws.send(['NEG-OPEN', 'n1', {}, msg.hex()])
        r = ws.recv()
        check(r[0] == 'NEG-MSG' and r[2] == '61000000',
              'NEG same set -> Skip')
        ws.send(['NEG-CLOSE', 'n1'])
        print(f'integration: {checks} checks passed')
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()

if __name__ == '__main__':
    main()
