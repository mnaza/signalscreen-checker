# Test fixtures

## unsigned.exe
Tiny unsigned PE (grade F, no signature).
```bash
printf 'int main(void){return 0;}\n' > /tmp/h.c
x86_64-w64-mingw32-gcc /tmp/h.c -o fixtures/unsigned.exe
```

## unsigned-pe32.exe
Tiny unsigned **32-bit** PE (optional-header magic `0x10b`). Exists to pin PE32 support:
the parser handled only `PeFile64` until 2026-08-28, so a 32-bit binary was rejected with
"not a PE" — the confusing answer for anyone shipping a 32-bit installer.
```bash
printf 'int main(void){return 0;}\n' > /tmp/h32.c
i686-w64-mingw32-gcc /tmp/h32.c -o fixtures/unsigned-pe32.exe
```
⚠️ **Still missing: a SIGNED 32-bit fixture.** The signature path is width-independent in
principle (the attribute certificate table is located identically), but that is reasoning,
not a test. To close it, sign this file in the project VM exactly as below.

## selfsigned-sha256.exe
Self-signed, SHA-256, NO timestamp — exercises signature-present + self-signed (−40) + no-timestamp (−40).
Properties (verified): digest SHA-256 (`2.16.840.1.101.3.4.2.1`), `O=SignalScreen Test`, subject == issuer, not expired.

Generated via the project's Windows VM (PowerShell `Set-AuthenticodeSignature`) because
`osslsigncode` wasn't available in the build sandbox:
```powershell
# in the guest, on a copy of unsigned.exe at C:\Users\probe\tosign.exe:
$c = New-SelfSignedCertificate -Type CodeSigningCert `
       -Subject "O=SignalScreen Test,CN=SignalScreen Test CA" `
       -CertStoreLocation Cert:\CurrentUser\My -HashAlgorithm SHA256
Set-AuthenticodeSignature -FilePath C:\Users\probe\tosign.exe -Certificate $c -HashAlgorithm SHA256
# then scp tosign.exe back to fixtures/selfsigned-sha256.exe
```
(`Set-AuthenticodeSignature` reports `UnknownError` because the self-signed chain isn't
trusted — irrelevant; the embedded signature is present and parses correctly.)

Note: the Task-1 API spike was validated against a real signed installer
(`~/Downloads/ce-cli-2024.3.26-win64.exe`) — not committed (large, third-party).
