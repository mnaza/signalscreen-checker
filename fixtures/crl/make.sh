#!/usr/bin/env bash
# Regenerates the revocation-check fixtures. Keys are made fresh in a temp dir
# and thrown away; only the DER certificates and CRLs are kept. Rerunnable.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
cd "$w"

REVOKED_SERIAL=00B66FB54147C00BE35AAA87F3514E059E
CDP='http://crl.example-ca.test/ca.crl'
CDP2='http://crl.sectigo.com/test.crl'
AIA='http://crt.example-ca.test/ca.cer'

cat > leaf.ext <<EXT
basicConstraints=CA:FALSE
keyUsage=digitalSignature
authorityKeyIdentifier=keyid
extendedKeyUsage=codeSigning
crlDistributionPoints=URI:$CDP,URI:$CDP2
authorityInfoAccess=OCSP;URI:http://ocsp.example-ca.test/,caIssuers;URI:$AIA,caIssuers;URI:$AIA
EXT
cat > ca.ext <<EXT
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EXT

mkca() { # name cn
  openssl genrsa -out "$1.key" 2048 2>/dev/null
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -signkey "$1.key" -sha256 \
    -not_before 20260101000000Z -not_after 20360101000000Z \
    -set_serial 0x01 -extfile ca.ext -out "$1.pem" 2>/dev/null
  openssl x509 -in "$1.pem" -outform DER -out "$out/$3"
}
mkca ca "SignalScreen Test CA" ca.der
mkca other "SignalScreen Other CA" other-ca.der
# Same subject as ca, different key: for issuer selection by key identifier.
mkca twin "SignalScreen Test CA" ca-twin.der

mkleaf() { # serial outfile
  openssl genrsa -out leaf.key 2048 2>/dev/null
  openssl req -new -key leaf.key -subj "/CN=SignalScreen Test Publisher" -out leaf.csr
  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -sha256 \
    -not_before 20260101000000Z -not_after 20271231000000Z \
    -set_serial "0x$1" -extfile leaf.ext -outform DER -out "$out/$2" 2>/dev/null
}
mkleaf "$REVOKED_SERIAL" leaf-revoked.der
mkleaf 1001 leaf-good.der

mkcrl() { # name subject-cn outfile
  mkdir -p "db-$1"
  # 2nd field (expiry) is unused by -gencrl; any date will do.
  printf 'R\t261231000000Z\t260909000000Z,keyCompromise\t%s\tunknown\t/CN=SignalScreen Test Publisher\n' \
    "$REVOKED_SERIAL" > "db-$1/index.txt"
  echo 01 > "db-$1/crlnumber"
  cat > "$1.cnf" <<CNF
[ca]
default_ca=CA_default
[CA_default]
database=db-$1/index.txt
crlnumber=db-$1/crlnumber
default_md=sha256
default_crl_days=30
unique_subject=no
CNF
  openssl ca -config "$1.cnf" -gencrl -keyfile "$1.key" -cert "$1.pem" \
    -crl_lastupdate 261101000000Z -crl_nextupdate 261129000000Z \
    -out "$1.crl.pem" 2>/dev/null
  openssl crl -in "$1.crl.pem" -outform DER -out "$out/$2"
}
mkcrl ca ca.crl
mkcrl other other.crl

# Same TBS, last signature byte flipped (the signature is the last thing in the file).
cp -f "$out/ca.crl" "$out/ca-badsig.crl"
last=$(( 0x$(tail -c1 "$out/ca.crl" | od -An -tx1 | tr -d ' ') ^ 0xff ))
printf "$(printf '\\x%02x' "$last")" |
  dd of="$out/ca-badsig.crl" bs=1 seek=$(( $(stat -c %s "$out/ca.crl") - 1 )) conv=notrunc 2>/dev/null

# Variants of ca.crl with a mutated TBS, re-signed with the CA key (openssl ca
# cannot emit these). Each one is otherwise a valid CRL from ca.
python3 -I - "$out" "$w" <<'PY'
import subprocess, sys
out, w = sys.argv[1], sys.argv[2]

def parse(b, i=0):
    tag = b[i]; n = b[i+1]; i += 2
    if n & 0x80:
        k = n & 0x7f; n = int.from_bytes(b[i:i+k], 'big'); i += k
    body = b[i:i+n]
    if tag & 0x20:
        kids = []; j = 0
        while j < len(body):
            kid, j = parse(body, j); kids.append(kid)
        return [tag, kids], i + n
    return [tag, body], i + n

def ser(nd):
    body = b''.join(ser(c) for c in nd[1]) if isinstance(nd[1], list) else nd[1]
    n = len(body)
    ln = bytes([n]) if n < 128 else (bytes([0x80 | (n.bit_length()+7)//8]) + n.to_bytes((n.bit_length()+7)//8, 'big'))
    return bytes([nd[0]]) + ln + body

def seq(*k): return [0x30, list(k)]
def prim(t, b): return [t, b]
def ext(oid, crit, val):
    k = [prim(6, oid)] + ([prim(1, b'\xff')] if crit else []) + [prim(4, ser(val) if isinstance(val, list) else val)]
    return seq(*k)
DELTA = bytes.fromhex('551d1b'); IDP = bytes.fromhex('551d1c'); UNKNOWN = bytes.fromhex('2a0304')

crl = parse(open(out + '/ca.crl', 'rb').read())[0]

def variant(name, mutate):
    c = parse(ser(crl))[0]
    tbs = c[1][0]
    mutate(tbs)
    tb = ser(tbs)
    open(w + '/tbs', 'wb').write(tb)
    subprocess.run(['openssl', 'dgst', '-sha256', '-sign', w + '/ca.key', '-out', w + '/sig', w + '/tbs'], check=True)
    sig = open(w + '/sig', 'rb').read()
    open(out + '/' + name, 'wb').write(ser(seq(tbs, c[1][1], prim(3, b'\x00' + sig))))

def exts(tbs): return tbs[1][6][1][0][1]
def add_ext(*e):
    return lambda tbs: exts(tbs).extend(e)

def explicit_false(tbs):
    e = exts(tbs)[0]  # crlNumber, non-critical; spell out the DEFAULT
    e[1].insert(1, prim(1, b'\x00'))
variant('ca-explicit-false.crl', explicit_false)
variant('ca-delta.crl', add_ext(ext(DELTA, True, bytes.fromhex('020101'))))
variant('ca-idp-reasons.crl', add_ext(ext(IDP, True, seq(prim(0x83, b'\x07\x80')))))
variant('ca-idp-indirect.crl', add_ext(ext(IDP, True, seq(prim(0x84, b'\xff')))))
variant('ca-idp-cacerts.crl', add_ext(ext(IDP, True, seq(prim(0x82, b'\xff')))))
variant('ca-idp-attrcerts.crl', add_ext(ext(IDP, True, seq(prim(0x85, b'\xff')))))
variant('ca-idp-unscoped.crl', add_ext(ext(IDP, True, seq(prim(0x81, b'\xff')))))
def idp_url(u):
    # IDP { distributionPoint [0] { fullName [0] { uniformResourceIdentifier [6] } } }
    return seq([0xa0, [[0xa0, [prim(0x86, u)]]]])
variant('ca-idp-url.crl', add_ext(ext(IDP, True, idp_url(b'http://crl.example-ca.test/ca.crl'))))
variant('ca-idp-other-url.crl', add_ext(ext(IDP, True, idp_url(b'http://crl.example-ca.test/partition-2.crl'))))
# distributionPoint [0] { nameRelativeToCRLIssuer [1] { CN=partition } }
rel = seq([0xa0, [[0xa1, [seq(prim(6, bytes.fromhex('550403')), prim(0x0c, b'partition'))]]]])
variant('ca-idp-relative.crl', add_ext(ext(IDP, True, rel)))
variant('ca-crit-unknown.crl', add_ext(ext(UNKNOWN, True, bytes.fromhex('0500'))))
variant('ca-entry-crit.crl', lambda t: t[1][5][1][0][1][2][1].append(ext(UNKNOWN, True, bytes.fromhex('0500'))))
variant('ca-no-next.crl', lambda t: t[1].pop(4))
def tbs_alg(tbs):
    tbs[1][1][1][0][1] = tbs[1][1][1][0][1][:-1] + b'\x0c'
variant('ca-tbs-alg.crl', tbs_alg)

# leaf-revoked with basicConstraints' DEFAULT critical=FALSE spelled out,
# re-signed by the CA: DER-invalid but accepted by parsers, and re-encoding
# drops the BOOLEAN, so the signature only verifies over the original bytes.
leaf = parse(open(out + '/leaf-revoked.der', 'rb').read())[0]
tbs = leaf[1][0]
xs = [k for k in tbs[1] if k[0] == 0xa3][0][1][0][1]
bc = [x for x in xs if x[1][0][1] == bytes.fromhex('551d13')][0]
bc[1].insert(1, prim(1, b'\x00'))
open(w + '/tbs', 'wb').write(ser(tbs))
subprocess.run(['openssl', 'dgst', '-sha256', '-sign', w + '/ca.key', '-out', w + '/sig', w + '/tbs'], check=True)
sig = open(w + '/sig', 'rb').read()
open(out + '/leaf-explicit-false.der', 'wb').write(ser(seq(tbs, leaf[1][1], prim(3, b'\x00' + sig))))
PY

# A certs-only PKCS#7 (.p7c) holding the CA, as some CAs serve at AIA.
openssl crl2pkcs7 -nocrl -certfile "$w/ca.pem" -outform DER -out "$out/ca.p7c"
