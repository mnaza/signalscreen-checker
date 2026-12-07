#!/usr/bin/env bash
# Certificates for the chain-walk unit tests in src/tsa.rs (no tokens: those
# tests call `chain_ok` on certificates directly). Keys are made fresh in a temp
# dir and thrown away; only the DER outputs are kept. A rerun gives new bytes.
#
#   loop-a.der, loop-b.der   A is issued by B and B by A, each signature real
#                            (A under B's key, B under A's key). Both are CAs
#                            (cA=TRUE), so each is an acceptable issuer of the
#                            other and the cycle A -> B -> A closes; A also
#                            carries the timeStamping EKU to start the walk.
#                            Nothing is a root: the walk must give false
#                            without hanging.
#   ca-flag-root.der         a throwaway root ("SignalScreen Test CA-flag Root")
#   ca-flag-int-ca.der       intermediate under it, basicConstraints cA=TRUE
#   ca-flag-int-leaf.der     the same subject and key, no basicConstraints
#                            (an end-entity certificate, like a code-signing leaf)
#   ca-flag-tsa.der          TSA (EKU timeStamping) issued by that subject: it
#                            verifies under both, but only chains through the CA
#   ca-flag-int-dead.der     the same subject and key again, CA, but issued by a
#                            throwaway "SignalScreen Nowhere CA": a dead end the
#                            walk must back out of to try the next candidate
#   long-root.der, long-1..4.der, long-tsa.der
#                            root -> 1 -> 2 -> 3 -> 4 -> TSA: five links from the
#                            TSA to the root, one over the limit; four to long-1
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
cd "$w"

start=20260101000000Z
end=20360101000000Z

key() { openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1" 2>/dev/null; }

cat > ext.cnf <<'EOF'
[tsa]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = critical,timeStamping
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[loop_a]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign,digitalSignature
extendedKeyUsage = timeStamping
[leaf]
keyUsage = critical,digitalSignature
extendedKeyUsage = codeSigning
EOF

# --- loop ---
key a.key; key b.key
openssl req -new -key a.key -subj "/CN=SignalScreen Loop A" -out a.csr
openssl req -new -key b.key -subj "/CN=SignalScreen Loop B" -out b.csr
# B0: a self-signed stand-in for B, only to give A an issuer named B.
openssl x509 -req -in b.csr -key b.key -not_before $start -not_after $end \
  -extfile ext.cnf -extensions ca -out b0.pem
openssl x509 -req -in a.csr -CA b0.pem -CAkey b.key -set_serial 0xa1 \
  -not_before $start -not_after $end -extfile ext.cnf -extensions loop_a -out a.pem
openssl x509 -req -in b.csr -CA a.pem -CAkey a.key -set_serial 0xb1 \
  -not_before $start -not_after $end -extfile ext.cnf -extensions ca -out b.pem
openssl x509 -in a.pem -outform DER -out "$out/loop-a.der"
openssl x509 -in b.pem -outform DER -out "$out/loop-b.der"

# --- cA flag ---
key r.key; key i.key; key t.key
openssl req -x509 -new -key r.key -subj "/CN=SignalScreen Test CA-flag Root" \
  -not_before $start -not_after $end -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out r.pem
openssl req -new -key i.key -subj "/CN=SignalScreen Test CA-flag Intermediate" -out i.csr
openssl x509 -req -in i.csr -CA r.pem -CAkey r.key -set_serial 0x11 \
  -not_before $start -not_after $end -extfile ext.cnf -extensions ca -out i-ca.pem
openssl x509 -req -in i.csr -CA r.pem -CAkey r.key -set_serial 0x12 \
  -not_before $start -not_after $end -extfile ext.cnf -extensions leaf -out i-leaf.pem
key n.key
openssl req -x509 -new -key n.key -subj "/CN=SignalScreen Nowhere CA" \
  -not_before $start -not_after $end -addext "basicConstraints=critical,CA:TRUE" -out n.pem
openssl x509 -req -in i.csr -CA n.pem -CAkey n.key -set_serial 0x13 \
  -not_before $start -not_after $end -extfile ext.cnf -extensions ca -out i-dead.pem
openssl req -new -key t.key -subj "/CN=SignalScreen Test CA-flag TSA" -out t.csr
openssl x509 -req -in t.csr -CA i-ca.pem -CAkey i.key -set_serial 0x21 \
  -not_before $start -not_after $end -extfile ext.cnf -extensions tsa -out t.pem
for n in r:root i-ca:int-ca i-leaf:int-leaf i-dead:int-dead t:tsa; do
  openssl x509 -in "${n%%:*}.pem" -outform DER -out "$out/ca-flag-${n##*:}.der"
done
# --- long chain ---
key l0.key
openssl req -x509 -new -key l0.key -subj "/CN=SignalScreen Long Root" \
  -not_before $start -not_after $end -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out l0.pem
cp -f l0.pem prev.pem; cp -f l0.key prev.key
for n in 1 2 3 4; do
  key "l$n.key"
  openssl req -new -key "l$n.key" -subj "/CN=SignalScreen Long $n" -out "l$n.csr"
  openssl x509 -req -in "l$n.csr" -CA prev.pem -CAkey prev.key -set_serial "0x3$n" \
    -not_before $start -not_after $end -extfile ext.cnf -extensions ca -out "l$n.pem"
  cp -f "l$n.pem" prev.pem; cp -f "l$n.key" prev.key
done
key lt.key
openssl req -new -key lt.key -subj "/CN=SignalScreen Long TSA" -out lt.csr
openssl x509 -req -in lt.csr -CA prev.pem -CAkey prev.key -set_serial 0x40 \
  -not_before $start -not_after $end -extfile ext.cnf -extensions tsa -out lt.pem
for n in 0:root 1:1 2:2 3:3 4:4 t:tsa; do
  openssl x509 -in "l${n%%:*}.pem" -outform DER -out "$out/long-${n##*:}.der"
done

echo "wrote loop-*.der, ca-flag-*.der and long-*.der to $out"
