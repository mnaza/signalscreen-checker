# Test fixtures

## unsigned.exe
Tiny unsigned PE (grade F, no signature).
```bash
printf 'int main(void){return 0;}\n' > /tmp/h.c
x86_64-w64-mingw32-gcc /tmp/h.c -o fixtures/unsigned.exe
```

## selfsigned-sha256.exe  (pending: requires osslsigncode)
Self-signed, SHA-256, NO timestamp — exercises signature-present + self-signed (−40) + no-timestamp (−40).
```bash
openssl req -x509 -newkey rsa:2048 -keyout /tmp/k.pem -out /tmp/c.pem -days 3650 -nodes \
  -subj "/O=SignalScreen Test/CN=SignalScreen Test CA"
openssl pkcs12 -export -out /tmp/cert.p12 -inkey /tmp/k.pem -in /tmp/c.pem -passout pass:test
cp fixtures/unsigned.exe /tmp/tosign.exe
osslsigncode sign -pkcs12 /tmp/cert.p12 -pass test -h sha256 \
  -in /tmp/tosign.exe -out fixtures/selfsigned-sha256.exe
```

Note: the Task-1 API spike was validated against a real signed installer
(`~/Downloads/ce-cli-2024.3.26-win64.exe`) — not committed (large, third-party).
