#!/usr/bin/env bash
# Certificates for the path-constraint tests in src/tsa.rs: intermediate EKU,
# pathLenConstraint and keyUsage. Keys are made fresh in a temp dir and thrown
# away; only the DER outputs are kept. A rerun gives new bytes.
#
# One "Upper" subject and key in several variants, so the same certificate
# below verifies under each and only the variant's extensions differ:
#   cons-root.der            root "SignalScreen Test Constraints Root"
#   cons-root-pl0.der        the same root subject and key, pathLenConstraint 0
#   cons-root-noks.der       the same again, keyUsage without keyCertSign
#   cons-upper.der           CA under the root, EKU timeStamping, no pathLen
#   cons-upper-pl0.der       ... pathLenConstraint 0
#   cons-upper-pl1.der       ... pathLenConstraint 1
#   cons-upper-cs.der        ... EKU codeSigning only
#   cons-upper-any.der       ... EKU anyExtendedKeyUsage
#   cons-upper-noks.der      ... cA=TRUE but keyUsage digitalSignature,cRLSign
#   cons-lower.der           CA "Lower" issued by Upper
#   cons-roll.der            self-issued Upper -> Upper (new key, a key rollover)
#   cons-tsa-upper.der       TSA issued by Upper
#   cons-tsa-lower.der       TSA issued by Lower
#   cons-tsa-roll.der        TSA issued by Upper under the rollover key
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
cd "$w"

start=20260101000000Z
end=20360101000000Z

key() { openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1" 2>/dev/null; }

cat > ext.cnf <<'CNF'
[tsa]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[ts]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
extendedKeyUsage = timeStamping
[pl0]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
extendedKeyUsage = timeStamping
[pl1]
basicConstraints = critical,CA:TRUE,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
extendedKeyUsage = timeStamping
[cs]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
extendedKeyUsage = codeSigning
[any]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
extendedKeyUsage = anyExtendedKeyUsage
[noks]
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,cRLSign
extendedKeyUsage = timeStamping
CNF

root() { # name extra-ext...
  local o=$1; shift
  openssl req -x509 -new -key r.key -subj "/CN=SignalScreen Test Constraints Root" \
    -not_before $start -not_after $end "$@" -out "$o"
}
sign() { # csr ca-pem ca-key serial section out
  openssl x509 -req -in "$1" -CA "$2" -CAkey "$3" -set_serial "$4" \
    -not_before $start -not_after $end -extfile ext.cnf -extensions "$5" -out "$6" 2>/dev/null
}

key r.key; key u.key; key u2.key; key l.key; key t.key
root root.pem -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
root root-pl0.pem -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
root root-noks.pem -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,digitalSignature,cRLSign"

openssl req -new -key u.key -subj "/CN=SignalScreen Test Constraints Upper" -out u.csr
openssl req -new -key u2.key -subj "/CN=SignalScreen Test Constraints Upper" -out u2.csr
openssl req -new -key l.key -subj "/CN=SignalScreen Test Constraints Lower" -out l.csr
openssl req -new -key t.key -subj "/CN=SignalScreen Test Constraints TSA" -out t.csr

n=1
for v in ts:upper pl0:upper-pl0 pl1:upper-pl1 cs:upper-cs any:upper-any noks:upper-noks; do
  sign u.csr root.pem r.key "0x5$n" "${v%%:*}" "${v##*:}.pem"; n=$((n+1))
done
sign l.csr upper.pem u.key 0x61 ca lower.pem
sign u2.csr upper.pem u.key 0x62 ca roll.pem
sign t.csr upper.pem u.key 0x71 tsa tsa-upper.pem
sign t.csr lower.pem l.key 0x72 tsa tsa-lower.pem
sign t.csr roll.pem u2.key 0x73 tsa tsa-roll.pem

for f in root root-pl0 root-noks upper upper-pl0 upper-pl1 upper-cs upper-any upper-noks \
         lower roll tsa-upper tsa-lower tsa-roll; do
  openssl x509 -in "$f.pem" -outform DER -out "$out/cons-$f.der"
done
echo "wrote cons-*.der to $out"
