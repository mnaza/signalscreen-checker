#!/usr/bin/env bash
# Regenerates the timestamp attack fixtures and the test TSA PKI. Every blob is
# a real RFC 3161 Authenticode PKCS#7 (real-digicert-rfc3161.p7) with its
# timestamp token replaced or mutated; only the timestamp attribute is touched,
# every other byte (and so the outer signature) is kept as is. Keys are made
# fresh in a temp dir and thrown away; only the DER outputs are kept. Rerunnable
# (a rerun gives new bytes: new keys, genTime = now).
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
cd "$w"

BASE="$out/real-digicert-rfc3161.p7"
OTHER="$out/real-sectigo-rfc3161.p7"

cat > p7.py <<'PY'
# DER surgery on an Authenticode PKCS#7. Only the TLVs on the path to the
# change are re-encoded; every sibling keeps its original bytes.
import hashlib, sys

def hdr(b):
    n = b[1]
    if n == 0x80:
        raise SystemExit('indefinite length not supported')
    if n & 0x80:
        k = n & 0x7f
        return 2 + k, int.from_bytes(b[2:2 + k], 'big')
    return 2, n

def body(t):
    h, n = hdr(t)
    return t[h:h + n]

def kids(t):
    b = body(t); out = []; i = 0
    while i < len(b):
        h, n = hdr(b[i:])
        out.append(b[i:i + h + n]); i += h + n
    return out

def enc(tag, content):
    n = len(content)
    if n < 128:
        ln = bytes([n])
    else:
        k = (n.bit_length() + 7) // 8
        ln = bytes([0x80 | k]) + n.to_bytes(k, 'big')
    return bytes([tag]) + ln + content

def oid(t):
    return body(t)

def at(t, path, fn):
    """Replace the TLV at `path` (child indexes) inside t with fn(that TLV)."""
    if not path:
        return fn(t)
    ks = kids(t)
    ks[path[0]] = at(ks[path[0]], path[1:], fn)
    return enc(t[0], b''.join(ks))

def tail(p7):
    # A WIN_CERTIFICATE payload may carry alignment padding after the
    # ContentInfo; keep it so an edit changes nothing else.
    h, n = hdr(p7)
    return p7[h + n:]

def edit(p7, path, fn):
    return at(p7[:len(p7) - len(tail(p7))], path, fn) + tail(p7)

def get(t, path):
    for i in path:
        t = kids(t)[i]
    return t

TS_OID = bytes.fromhex('2b0601040182370303 01'.replace(' ', ''))  # 1.3.6.1.4.1.311.3.3.1

# ContentInfo -> [0] -> SignedData -> signerInfos (last) -> first SignerInfo
def signer_path(p7):
    sd = get(p7, [1, 0])
    return [1, 0, len(kids(sd)) - 1, 0]

def index(t, pred):
    for i, k in enumerate(kids(t)):
        if pred(k):
            return i
    raise SystemExit('not found')

def token_path(p7):
    sp = signer_path(p7)
    si = get(p7, sp)
    ua = index(si, lambda k: k[0] == 0xa1)
    attr = index(get(p7, sp + [ua]), lambda k: oid(kids(k)[0]) == TS_OID)
    return sp + [ua, attr, 1, 0]  # Attribute -> values SET -> first value

def sig_path(p7):
    sp = signer_path(p7)
    return sp + [index(get(p7, sp), lambda k: k[0] == 0x04)]

cmd, args = sys.argv[1], sys.argv[2:]
rd = lambda p: open(p, 'rb').read()
if cmd == 'imprint':  # sha256 of the outer signature's content octets
    p7 = rd(args[0])
    print(hashlib.sha256(body(get(p7, sig_path(p7)))).hexdigest())
elif cmd == 'token':  # base out: write the token ContentInfo
    p7 = rd(args[0])
    open(args[1], 'wb').write(get(p7, token_path(p7)))
elif cmd == 'put-token':  # base token out
    p7, tok = rd(args[0]), rd(args[1])
    open(args[2], 'wb').write(edit(p7, token_path(p7), lambda _: tok))
elif cmd == 'flip-sig':  # base out
    p7 = rd(args[0])
    def flip(t):
        h, n = hdr(t); b = bytearray(t); b[h + n // 2] ^= 0x01; return bytes(b)
    open(args[1], 'wb').write(edit(p7, sig_path(p7), flip))
elif cmd == 'flip-gentime':  # base out: seconds units digit of TSTInfo genTime
    p7 = rd(args[0])
    tp = token_path(p7)
    # token ContentInfo -> [0] -> SignedData -> encapContentInfo -> [0] -> OCTET STRING
    def edit_octets(o):
        h, n = hdr(o)
        tst = o[h:h + n]
        def bump(g):
            gh, gn = hdr(g); b = bytearray(g)
            assert b[0] == 0x18, 'genTime is not GeneralizedTime'
            i = gh + 13  # YYYYMMDDhhmm|s|s
            b[i] = ord('0') + (b[i] - ord('0') + 1) % 10
            return bytes(b)
        new = at(tst, [4], bump)  # version, policy, messageImprint, serialNumber, genTime
        assert len(new) == len(tst)
        return o[:h] + new
    open(args[1], 'wb').write(edit(p7, tp + [1, 0, 2, 1, 0], edit_octets))
elif cmd == 'swap-cert':  # token old.der new.der out: replace a cert in the token's bag
    tok, old, new = rd(args[0]), rd(args[1]), rd(args[2])
    sd = get(tok, [1, 0])
    ci = index(sd, lambda k: k[0] == 0xa0)
    def swap(c):
        ks = kids(c)
        assert old in ks, 'cert not in bag'
        return enc(c[0], b''.join(new if k == old else k for k in ks))
    open(args[3], 'wb').write(at(tok, [1, 0, ci], swap))
else:
    raise SystemExit('unknown command ' + cmd)
PY
p7() { python3 -I "$w/p7.py" "$@"; }

IMPRINT=$(p7 imprint "$BASE")

cat > root.ext <<EXT
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EXT
cat > tsa.ext <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT
cat > noeku.ext <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT

genkey() { # alg out
  if [ "$1" = ec ]; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$2" 2>/dev/null
  else
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$2" 2>/dev/null
  fi
}
mkroot() { # name alg subject
  genkey "$2" "$1.key"
  openssl req -new -key "$1.key" -subj "$3" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -signkey "$1.key" -sha256 \
    -not_before 20260101000000Z -not_after 20360101000000Z \
    -set_serial 0x01 -extfile root.ext -out "$1.pem" 2>/dev/null
}
mktsa() { # name alg root cn not_after [extfile] [reuse-key-of]
  [ -n "${7:-}" ] && cp -f "$7.key" "$1.key" || genkey "$2" "$1.key"
  openssl req -new -key "$1.key" -subj "/O=SignalScreen Test/CN=$4" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -sha256 \
    -not_before 20260101000000Z -not_after "$5" \
    -set_serial 0x1001 -extfile "${6:-tsa.ext}" -out "$1.pem" 2>/dev/null
  openssl x509 -in "$1.pem" -outform DER -out "$1.der"
}
token() { # tsa-name out-token [chain.pem]
  cat > "$1.cnf" <<CNF
[tsa]
default_tsa=t
[t]
serial=$w/$1.serial
signer_digest=sha256
default_policy=1.2.3.4.1
digests=sha256
accuracy=secs:1
ordering=no
tsa_name=no
ess_cert_id_chain=no
ess_cert_id_alg=sha256
CNF
  echo 01 > "$1.serial"
  openssl ts -query -digest "$IMPRINT" -sha256 -cert -no_nonce -out "$1.tsq" 2>/dev/null
  openssl ts -reply -config "$1.cnf" -queryfile "$1.tsq" -signer "$1.pem" -inkey "$1.key" \
    ${3:+-chain "$3"} -token_out -out "$2" 2>/dev/null
}

# Attacker: an openssl TSA under its own root, which copies the subject of the
# real DigiCert Trusted Root G4, so only a check of the root key tells them
# apart. The imprint is correctly bound to the base blob's outer signature.
mkroot evil rsa "/C=US/O=DigiCert Inc/OU=www.digicert.com/CN=DigiCert Trusted Root G4"
mktsa evil-tsa rsa evil "Attacker TSA" 20360101000000Z
token evil-tsa evil.tok evil.pem
p7 put-token "$BASE" evil.tok "$out/forged-own-tsa.p7"

# A real token lifted from another file: its imprint is for that file's signature.
p7 token "$OTHER" other.tok
p7 put-token "$BASE" other.tok "$out/moved-token.p7"

p7 flip-sig "$BASE" "$out/sig-flipped.p7"
p7 flip-gentime "$BASE" "$out/tstinfo-flipped.p7"

# Test PKI: a root the tests trust explicitly (never shipped as a pinned root).
mkroot root rsa "/O=SignalScreen Test/CN=SignalScreen Test TSA Root"
openssl x509 -in root.pem -outform DER -out "$out/test-tsa-root.der"

mktsa good rsa root "SignalScreen Test TSA" 20360101000000Z
token good good.tok
p7 put-token "$BASE" good.tok "$out/test-good.p7"

# Same key, issuer and serial as `good`, but no EKU. The token is made with
# `good` (openssl ts refuses a signer without timeStamping) and the cert in its
# bag swapped, so the signature still verifies and only the EKU is missing.
# (The ESS signingCertificateV2 hash then names `good`; it is not checked.)
mktsa noeku rsa root "SignalScreen Test TSA" 20360101000000Z noeku.ext good
p7 swap-cert good.tok good.der noeku.der noeku.tok
p7 put-token "$BASE" noeku.tok "$out/test-no-eku.p7"

# Signer valid 2026-01-01..2026-06-01; genTime is the time this script runs.
mktsa expired rsa root "SignalScreen Test TSA Expired" 20260601000000Z
token expired expired.tok
p7 put-token "$BASE" expired.tok "$out/test-expired.p7"

# P-256 root and TSA (ecdsa-with-SHA256 throughout).
mkroot ecroot ec "/O=SignalScreen Test/CN=SignalScreen Test ECDSA TSA Root"
openssl x509 -in ecroot.pem -outform DER -out "$out/test-ecdsa-root.der"
mktsa ectsa ec ecroot "SignalScreen Test ECDSA TSA" 20360101000000Z
token ectsa ectsa.tok
p7 put-token "$BASE" ectsa.tok "$out/test-ecdsa.p7"
