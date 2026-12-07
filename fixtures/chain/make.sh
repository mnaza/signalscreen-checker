#!/usr/bin/env bash
# Regenerates the code-signing chain fixtures. Keys are made in a temp dir and
# thrown away; only the DER certificates are kept. A rerun gives new bytes.
#   root, int, leaf        private PKI: leaf (codeSigning, AIA -> int) <- int <- root
#   leaf-serverauth        leaf with only the serverAuth EKU, issued by int
#   forged-int, forged-leaf  an intermediate named like DigiCert's code-signing
#                          CA, claiming DigiCert Trusted Root G4 as issuer, signed
#                          with an attacker key; and a leaf it issued
#   p521-int, p521-leaf    an intermediate on P-521 (a curve not checked) under root
#   forged-leaf-serverauth forged-int's leaf with only the serverAuth EKU
#   rekeyed-int            named like forged-int, issued by a self-made root under
#                          G4's exact name but a new key (so its AKI names a key
#                          that is not pinned), leaf rekeyed-leaf
#   int-twin               same name as int, another key (a stale bag copy)
#   int.p7c                int as a certs-only PKCS#7, as some AIA URLs serve it
#   root-twin, int-old, leaf-old  an older key of root under its exact name, and
#                          a chain under it
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
g4="$out/../../roots/codesign/ddfb16cd4931c973a2037d3fc83a4d7d775d05e4.der"
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
cd "$w"

cat > ext.cnf <<'CNF'
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
[rootca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
authorityInfoAccess = caIssuers;URI:http://pki.example.test/int.cer
[serverauth]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
CNF

key() { openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key" 2>/dev/null; }
# issue <name> <subject> <issuer-cert> <issuer-key> <section> [issuer-name]
issue() {
  openssl req -new -key "$1.key" -subj "$2" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$3" -CAkey "$4" -set_serial "0x$(openssl rand -hex 8)" \
    -days 3650 -sha256 -extfile ext.cnf -extensions "$5" -out "$1.pem" 2>/dev/null
  openssl x509 -in "$1.pem" -outform DER -out "$out/$1.der"
}

key root
openssl req -new -x509 -key root.key -subj "/O=SignalScreen Test/CN=Test Code Signing Root" \
  -days 3650 -sha256 -config ext.cnf -extensions ca -out root.pem
openssl x509 -in root.pem -outform DER -out "$out/root.der"
key int;  issue int  "/O=SignalScreen Test/CN=Test Code Signing CA" root.pem root.key ca
key leaf; issue leaf "/O=Victim Software Ltd/CN=Victim Software Ltd" int.pem int.key leaf
key leaf-serverauth; issue leaf-serverauth "/CN=Server Auth Only" int.pem int.key serverauth

# The forger's "root": their own key under DigiCert Trusted Root G4's exact name.
openssl x509 -inform DER -in "$g4" -out g4.pem
key fake-g4
openssl x509 -in g4.pem -signkey fake-g4.key -out fake-g4.pem 2>/dev/null
key forged-int
issue forged-int "/C=US/O=DigiCert, Inc./CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1" \
  fake-g4.pem fake-g4.key ca
cp forged-int.pem fi.pem
key forged-leaf
issue forged-leaf "/O=Victim Software Ltd/CN=Victim Software Ltd" fi.pem forged-int.key leaf

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out p521-int.key
issue p521-int "/O=SignalScreen Test/CN=Test P-521 CA" root.pem root.key ca
key p521-leaf; issue p521-leaf "/O=Victim Software Ltd/CN=P-521 Leaf" p521-int.pem p521-int.key leaf

key forged-leaf-serverauth
issue forged-leaf-serverauth "/O=Victim Software Ltd/CN=Victim Software Ltd" fi.pem forged-int.key serverauth

key rekey
openssl x509 -x509toreq -in g4.pem -signkey rekey.key -out rekey.csr 2>/dev/null
openssl x509 -req -in rekey.csr -signkey rekey.key -days 3650 -sha256 \
  -extfile ext.cnf -extensions rootca -out rekey.pem 2>/dev/null
key rekeyed-int
issue rekeyed-int "/C=US/O=DigiCert, Inc./CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1" \
  rekey.pem rekey.key ca
cp rekeyed-int.pem ri.pem
key rekeyed-leaf
issue rekeyed-leaf "/O=Victim Software Ltd/CN=Victim Software Ltd" ri.pem rekeyed-int.key leaf

key int-twin; issue int-twin "/O=SignalScreen Test/CN=Test Code Signing CA" root.pem root.key ca
openssl crl2pkcs7 -nocrl -certfile int.pem -outform DER -out "$out/int.p7c"

# An older key of the test root, under its exact name, and an intermediate it
# issued: a bag that carries a CA's previous root.
key root-twin
openssl x509 -x509toreq -in root.pem -signkey root-twin.key -out rt.csr 2>/dev/null
openssl x509 -req -in rt.csr -signkey root-twin.key -days 3650 -sha256 \
  -extfile ext.cnf -extensions rootca -out root-twin.pem 2>/dev/null
openssl x509 -in root-twin.pem -outform DER -out "$out/root-twin.der"
key int-old; issue int-old "/O=SignalScreen Test/CN=Test Code Signing CA" root-twin.pem root-twin.key ca
cp int-old.pem io.pem
key leaf-old; issue leaf-old "/O=Victim Software Ltd/CN=Victim Software Ltd" io.pem int-old.key leaf
