# signalscreen-checker

Windows code-signing hygiene checker. Parses the Authenticode signature embedded in a
PE file and grades it A–F. Pure Rust, no Windows dependency — it runs on Linux, macOS
and Windows alike.

This is the engine behind the free checker at [signalscreen.dev](https://signalscreen.dev).

## What it does not do

Stating this first, because the distinction is the entire point of the project.

**A grade here is not a SmartScreen prediction.** Microsoft SmartScreen makes a
*reputation* judgement, and reputation is separate from whether your certificate is
valid. A properly signed release with an A grade can still show "Windows protected
your PC", and that is the problem the hosted product exists to measure — by actually
running the file in a clean VM and reading the dialog. This crate only tells you
whether your signing is clean, which is a necessary condition and not a sufficient one.

Two further limits, so nothing here is oversold:

- **`signature.valid` means "the signature parsed and a signer certificate was found"**,
  not that the image hash was recomputed and compared. Full image-hash verification is
  not implemented.
- **Both PE32 and PE32+ are parsed**, but only the 64-bit path has a *signed* fixture.
  The signature lives in the attribute certificate table, which is located the same way
  for both widths, so the 32-bit signed path is expected to work and is not yet proven
  by a test.

## Install

```
cargo install signalscreen-checker
```

## CLI

```
$ signalscreen-check fixtures/selfsigned-sha256.exe
Signing hygiene: F (20/100)
  file: fixtures/selfsigned-sha256.exe
  [Pass] signature: Authenticode signature is present and well-formed.
  [Fail] timestamp: No RFC-3161 timestamp; the signature stops validating once the certificate expires.
  [Pass] digest: Modern digest algorithm.
  [Fail] chain: Certificate is self-signed (no issuing CA); it has no reputation.
  [Pass] expiry: Certificate validity is healthy.

$ signalscreen-check installer.exe --json
```

The JSON form is the canonical output; every other surface consumes it.

## Library

```rust
use signalscreen_checker::analyze;

let data = std::fs::read("installer.exe")?;
let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)?
    .as_secs() as i64;

let report = analyze("installer.exe", &data, now)?;
println!("{} ({}/100)", report.grade, report.score);
```

`now_unix` is injected rather than read internally so that expiry checks are
deterministic under test.

## Grading

The score starts at 100 and subtracts a penalty per failing check.

| Check | Condition | Penalty |
|---|---|---|
| `signature` | no Authenticode signature | 100 (grade F outright) |
| `timestamp` | no RFC-3161 timestamp | 40 |
| `chain` | self-signed | 40 |
| `digest` | SHA-1 digest algorithm | 30 |
| `expiry` | certificate expired | 20 |
| `expiry` | expires within 30 days | 10 (warning) |

A 90–100 · B 80–89 · C 70–79 · D 60–69 · F below 60.

The weights encode a thesis rather than a standard: a missing timestamp costs as much
as a self-signed chain, because when the certificate expires an untimestamped signature
stops validating everywhere, retroactively, on binaries you shipped years ago.

## Implementation note

One subtlety worth writing down, because naive code gets it wrong and still appears to
work: **the signer's leaf certificate is selected by the `SignerInfo.sid`, not by taking
the first entry of the PKCS#7 certificate bag.** That bag holds the whole bundle — leaf
plus intermediates plus root — in no guaranteed order, and the first entry is very often
a CA. Grading it produces confident, entirely wrong output: a CA certificate is not
self-signed in the way the leaf would be, and its expiry is years away.

`API_NOTES.md` records the parts of the `authenticode` 0.4 API this depends on, verified
against real signed binaries.

## Tests

```
cargo test
```

15 tests. Fixtures are self-contained: `unsigned.exe` and `unsigned-pe32.exe` are
compiled do-nothing PEs (64- and 32-bit), and `selfsigned-sha256.exe` is the 64-bit one
signed with a throwaway test CA. No third-party binary is committed.

## Licence

Dual-licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your
option.
