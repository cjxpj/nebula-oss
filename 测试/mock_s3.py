import hashlib, hmac, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ACCESS = 'TESTKEY123'
SECRET = 'TESTSECRET456'
REGION = 'us-test-1'

store = {}
log = []

def enc(s):
    return urllib.parse.quote(s, safe='-_.~')

def sign(key, msg):
    return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).digest()

def signing_key(secret, date, region):
    k = ('AWS4' + secret).encode()
    k = sign(k, date)
    k = sign(k, region)
    k = sign(k, 's3')
    k = sign(k, 'aws4_request')
    return k

def parse_query(raw):
    items = []
    if not raw:
        return items
    for part in raw.split('&'):
        if '=' in part:
            k, v = part.split('=', 1)
        else:
            k, v = part, ''
        items.append((k, v))
    return items

def expected_sig(method, path, query, headers, signed_names, payload_hash, amz_date, scope, secret=SECRET):
    canon_headers = ''
    for name in signed_names:
        val = headers.get(name, '')
        val = ' '.join(val.strip().split())
        canon_headers += name + ':' + val + '\n'
    canon = '\n'.join([method, path, query, canon_headers, ';'.join(signed_names), payload_hash])
    sts = '\n'.join(['AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canon.encode()).hexdigest()])
    date = scope.split('/')[0]
    region = scope.split('/')[1]
    return hmac.new(signing_key(secret, date, region), sts.encode(), hashlib.sha256).hexdigest(), canon

class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a):
        pass
    def _handle(self):
        ln = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(ln) if ln else b''
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = parsed.query
        headers = {k.lower(): v for k, v in self.headers.items()}
        if 'host' not in headers:
            headers['host'] = self.headers.get('Host', '')
        qs = parse_query(query)
        qmap = dict(qs)
        ok = True
        why = ''
        try:
            if 'X-Amz-Signature' in qmap:
                sig = qmap['X-Amz-Signature']
                canon_items = [(k, v) for k, v in qs if k != 'X-Amz-Signature']
                canon_query = '&'.join(k + '=' + v for k, v in canon_items)
                cred = urllib.parse.unquote(qmap['X-Amz-Credential'])
                scope = cred.split('/', 1)[1]
                amz_date = qmap['X-Amz-Date']
                exp, canon = expected_sig('GET', path, canon_query, headers, ['host'], 'UNSIGNED-PAYLOAD', amz_date, scope)
                if sig != exp:
                    ok = False; why = 'presign mismatch canonical=' + repr(canon)
            elif 'authorization' in headers:
                auth = headers['authorization']
                cred = auth.split('Credential=', 1)[1].split(',', 1)[0]
                signed_names = auth.split('SignedHeaders=', 1)[1].split(',', 1)[0].split(';')
                sig = auth.split('Signature=', 1)[1].strip()
                scope = cred.split('/', 1)[1]
                amz_date = headers.get('x-amz-date', '')
                payload_hash = headers.get('x-amz-content-sha256', '')
                if hashlib.sha256(body).hexdigest() != payload_hash:
                    ok = False; why = 'payload hash mismatch ' + payload_hash + ' vs ' + hashlib.sha256(body).hexdigest()
                else:
                    exp, canon = expected_sig(self.command, path, query, headers, signed_names, payload_hash, amz_date, scope)
                    if sig != exp:
                        ok = False; why = 'sig mismatch canonical=' + repr(canon) + ' auth=' + auth
            else:
                ok = False; why = 'no auth'
        except Exception as e:
            ok = False; why = 'verify error ' + repr(e)
        if not ok:
            log.append((self.command, self.path, 'FAIL', why))
            data = ('<Error><Code>SignatureDoesNotMatch</Code><Message>' + why + '</Message></Error>').encode()
            self.send_response(403)
            self.send_header('Content-Type', 'application/xml')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(data)
            return
        key = urllib.parse.unquote(path)
        parts = key.lstrip('/').split('/', 1)
        bucket = parts[0] if parts else ''
        obj = parts[1] if len(parts) > 1 else ''
        log.append((self.command, self.path, 'OK', len(body)))
        if self.command == 'PUT':
            store[obj] = body
            self.send_response(200)
            self.send_header('ETag', '"' + hashlib.md5(body).hexdigest() + '"')
            self.send_header('Content-Length', '0')
            self.end_headers()
        elif self.command in ('GET', 'HEAD'):
            if obj == '' or 'list-type' in qmap:
                prefix = urllib.parse.unquote(qmap.get('prefix', ''))
                contents = []
                for k, v in sorted(store.items()):
                    if k.startswith(prefix):
                        contents.append(f'<Contents><Key>{k}</Key><Size>{len(v)}</Size><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>"x"</ETag></Contents>')
                if 'continuation-token' not in qmap and len(contents) > 2:
                    page = contents[:2]
                    xml = ('<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                           '<Name>' + bucket + '</Name><Prefix>' + prefix + '</Prefix><IsTruncated>true</IsTruncated>'
                           '<NextContinuationToken>tok2</NextContinuationToken>' + ''.join(page) + '</ListBucketResult>').encode()
                else:
                    if 'continuation-token' in qmap:
                        contents = contents[2:]
                    xml = ('<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                           '<Name>' + bucket + '</Name><Prefix>' + prefix + '</Prefix><IsTruncated>false</IsTruncated>'
                           + ''.join(contents) + '</ListBucketResult>').encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/xml')
                self.send_header('Content-Length', str(len(xml)))
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(xml)
            else:
                if obj not in store:
                    data = b'<Error><Code>NoSuchKey</Code></Error>'
                    self.send_response(404)
                    self.send_header('Content-Length', str(len(data)))
                    self.end_headers()
                    if self.command != 'HEAD':
                        self.wfile.write(data)
                else:
                    data = store[obj]
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/octet-stream')
                    self.send_header('Content-Length', str(len(data)))
                    self.end_headers()
                    if self.command != 'HEAD':
                        self.wfile.write(data)
        elif self.command == 'DELETE':
            if obj in store:
                del store[obj]
                self.send_response(204)
            else:
                self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()
        else:
            self.send_response(405)
            self.send_header('Content-Length', '0')
            self.end_headers()

    do_GET = _handle
    do_PUT = _handle
    do_HEAD = _handle
    do_DELETE = _handle
    do_POST = _handle

if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19090
    srv = ThreadingHTTPServer(('127.0.0.1', port), H)
    print('mock s3 on', port, flush=True)
    srv.serve_forever()
