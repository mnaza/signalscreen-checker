#!/usr/bin/env python3
"""Regenerate the pinned code-signing roots from Microsoft's authroot.stl.

Run from anywhere: python3 -I checker/roots/codesign/update.py
Needs: curl, cabextract. Writes <sha1>.der here and ../../src/codesign_roots.rs.

Which entries are pinned and which dates go with them: see `select`. Each
certificate is fetched by SHA-1 and checked against that SHA-1, which the CTL
lists. Both CTLs (authroot.stl and disallowedcert.stl) must carry Microsoft's
signature, chaining to the pinned Microsoft Root Certificate Authority 2010:
they come over plain HTTP.
"""
import datetime, hashlib, os, pathlib, struct, subprocess, sys, tempfile

BASE = "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/"
CTL_URL = BASE + "authrootstl.cab"
DISALLOWED_URL = BASE + "disallowedcertstl.cab"
CERT_URL = "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/{}.crt"
CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
HERE = pathlib.Path(__file__).resolve().parent
RS = HERE.parent.parent / "src" / "codesign_roots.rs"
CTL_ROOT = HERE.parent / "ctl-signer" / "microsoft-root-ca-2010.der"
CTL_ROOT_SHA256 = "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e"
CTL_SIGNING = "1.3.6.1.4.1.311.10.3.9"       # Microsoft Trust List Signing
DISALLOWED_USAGE = "1.3.6.1.4.1.311.10.3.30"  # the disallowed-certificate list
# The CTL names this subject algorithm (CERT_SIGNATURE_HASH_PROP_ID), but its
# entries are of two kinds, told apart by length: 16 bytes, the MD5 of the
# certificate's subjectPublicKey bits (so any certificate with that key), and
# 48 bytes, the SHA-384 of its raw TBSCertificate. Found by matching the
# 2026-10-19 list against the certificates in Microsoft's disallowedcert.sst:
# all 96 entries match that way, and no other hash of any part of them does.
DISALLOWED_ALGORITHM = "1.3.6.1.4.1.311.10.11.15"


def tlv(b, i):
    t = b[i]
    i += 1
    n = b[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return t, b[i:i + n], i + n


def items(b):
    i = 0
    while i < len(b):
        t, v, i = tlv(b, i)
        yield t, v


def oid(v):
    out, n = [v[0] // 40, v[0] % 40], 0
    for x in v[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            out.append(n)
            n = 0
    return ".".join(map(str, out))


def filetime_unix(v):
    """None for an empty value (no date). Anything else must be a FILETIME:
    reading an unknown shape as "no date" would silently re-enable a root."""
    if not v:
        return None
    if len(v) != 8:
        raise SystemExit(f"unexpected date property of {len(v)} bytes: {v.hex()}")
    return struct.unpack("<Q", v)[0] // 10_000_000 - 11644473600


def eku_list(v):
    return [oid(o) for _, o in items(next(items(v))[1])]


def oid_der(dotted):
    a = list(map(int, dotted.split(".")))
    body = bytes([a[0] * 40 + a[1]])
    for n in a[2:]:
        enc = [n & 0x7F]
        n >>= 7
        while n:
            enc.insert(0, 0x80 | (n & 0x7F))
            n >>= 7
        body += bytes(enc)
    return bytes([6, len(body)]) + body


def ctl_fields(stl):
    """The CTL's fields (SEQUENCE OF TLVs) out of its SignedData."""
    _, ci, _ = tlv(stl, 0)
    content = list(items(ci))[1][1]                   # [0] EXPLICIT
    signed_data = list(items(next(items(content))[1]))
    eci = list(items(signed_data[2][1]))              # encapContentInfo
    return list(items(next(items(eci[1][1]))[1]))     # [0] EXPLICIT -> CTL


def subjects(fields):
    for t, v in fields:
        if t != 0x30:
            continue
        subs = list(items(v))
        if subs and subs[0][0] == 0x30 and next(items(subs[0][1]))[0] == 0x04:
            return subs
    raise SystemExit("no trustedSubjects in the CTL")


def trusted_subjects(stl):
    return subjects(ctl_fields(stl))


def this_update(fields):
    for t, v in fields:
        if t == 0x17:                                 # UTCTime YYMMDDhhmmssZ
            d = datetime.datetime.strptime(v.decode(), "%y%m%d%H%M%SZ")
            return int(d.replace(tzinfo=datetime.timezone.utc).timestamp())
        if t == 0x18:                                 # GeneralizedTime
            d = datetime.datetime.strptime(v.decode(), "%Y%m%d%H%M%SZ")
            return int(d.replace(tzinfo=datetime.timezone.utc).timestamp())
    raise SystemExit("no ThisUpdate in the CTL")


def disallowed(stl):
    """(MD5s of subject keys, SHA-384s of TBSCertificates) Microsoft
    disallows; see DISALLOWED_ALGORITHM. A list for another usage, under
    another algorithm or with an entry of another length stops generation:
    read the wrong way, it would disallow nothing and say nothing."""
    fields = ctl_fields(stl)
    usage = [oid(o) for _, o in items(fields[0][1])]
    if DISALLOWED_USAGE not in usage:
        raise SystemExit(f"not the disallowed-certificate list: usage {usage}")
    algs = [oid(next(items(v))[1]) for t, v in fields
            if t == 0x30 and v[:1] == b"\x06" and oid(next(items(v))[1]).startswith("1.3.6.1.4.1.311.10.11.")]
    if algs != [DISALLOWED_ALGORITHM]:
        raise SystemExit(f"unexpected subject algorithm {algs}")
    keys, tbs = [], []
    for _, s in subjects(fields):
        entry = next(items(s))[1]
        if len(entry) == 16:
            keys.append(entry)
        elif len(entry) == 48:
            tbs.append(entry)
        else:
            raise SystemExit(f"a disallowed entry of {len(entry)} bytes: {entry.hex()}")
    return keys, tbs


def verify_ctl(stl):
    """Stops generation unless `stl` carries a valid signature, at its
    ThisUpdate, by a Microsoft Trust List Signing certificate chaining to the
    pinned Microsoft Root Certificate Authority 2010. The time is ThisUpdate
    because the publisher certificate is short-lived and Windows keeps using a
    list after it expires."""
    root = CTL_ROOT.read_bytes()
    if hashlib.sha256(root).hexdigest() != CTL_ROOT_SHA256:
        raise SystemExit(f"{CTL_ROOT} is not Microsoft Root Certificate Authority 2010")
    at = this_update(ctl_fields(stl))
    with tempfile.TemporaryDirectory() as tmp:
        t = pathlib.Path(tmp)
        (t / "ctl").write_bytes(stl)
        (t / "root.der").write_bytes(root)
        subprocess.run(["openssl", "x509", "-inform", "DER", "-in", t / "root.der",
                        "-out", t / "root.pem"], check=True, capture_output=True)
        r = subprocess.run(["openssl", "smime", "-verify", "-inform", "DER", "-in", t / "ctl",
                            "-CAfile", t / "root.pem", "-purpose", "any",
                            "-attime", str(at), "-signer", t / "signer.pem", "-out", os.devnull],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit(f"the CTL's signature does not verify: {r.stderr.strip()}")
        eku = subprocess.run(["openssl", "x509", "-in", t / "signer.pem", "-noout", "-ext",
                              "extendedKeyUsage", "-certopt", "ext_parse"],
                             capture_output=True, text=True, check=True).stdout
        if CTL_SIGNING not in eku and "Microsoft Trust List Signing" not in eku:
            raise SystemExit(f"the CTL's signer is not a trust-list signer: {eku.strip()}")


def roots(stl):
    for _, s in trusted_subjects(stl):
        parts = list(items(s))
        sha1 = parts[0][1].hex()
        props = {}
        for _, a in items(parts[1][1]) if len(parts) > 1 else []:
            ap = list(items(a))
            vals = [v for _, v in items(ap[1][1])]
            props[int(oid(ap[0][1]).rsplit(".", 1)[1])] = vals[0] if vals else b""
        picked = select(props)
        if picked is not None:
            yield (sha1, *picked)


def select(props):
    """(codeSigning NotBefore cutoff, disallowed-after date) for a CTL entry
    usable for code signing, else None. Dates are unix seconds or None.

    - No EKU property (9): every purpose; Microsoft lists its own roots so.
    - 104 disables the root for signatures made on or after its date, for the
      EKUs in 122 (all when 122 is absent). The date is kept, not applied: a
      signature timestamped before it still chains. An empty 104 carries no
      date and disables nothing (VeriSign G5 has one next to a codeSigning
      NotBefore, which would be meaningless on a disabled root).
    - 126 (for the EKUs in 127, all when absent): a leaf issued on or after
      it does not chain.
    """
    if 9 in props and CODE_SIGNING not in eku_list(props[9]):
        return None

    def scoped(eku_prop):
        scope = eku_list(props[eku_prop]) if props.get(eku_prop) else None
        return scope is None or CODE_SIGNING in scope

    disallowed = filetime_unix(props[104]) if 104 in props and scoped(122) else None
    cutoff = filetime_unix(props[126]) if 126 in props and scoped(127) else None
    return cutoff, disallowed


def fetch_stl(url, name, tmp):
    cab = os.path.join(tmp, name + ".cab")
    subprocess.run(["curl", "-sSfo", cab, url], check=True)
    subprocess.run(["cabextract", "-q", "-d", tmp, cab], check=True)
    stl = pathlib.Path(tmp, name + ".stl").read_bytes()
    verify_ctl(stl)
    return stl


def main():
    with tempfile.TemporaryDirectory() as tmp:
        stl = fetch_stl(CTL_URL, "authroot", tmp)
        keys, tbs = disallowed(fetch_stl(DISALLOWED_URL, "disallowedcert", tmp))
    picked = sorted(roots(stl))
    for old in HERE.glob("*.der"):
        old.unlink()
    for sha1, _, _ in picked:
        der = subprocess.run(["curl", "-sSf", CERT_URL.format(sha1)], check=True,
                             capture_output=True).stdout
        if hashlib.sha1(der).hexdigest() != sha1:
            raise SystemExit(f"{sha1}: downloaded certificate does not match its SHA-1")
        (HERE / f"{sha1}.der").write_bytes(der)
    lines = [
        "//! Generated by checker/roots/codesign/update.py from Microsoft's authroot.stl",
        f"//! on {datetime.date.today().isoformat()}. Do not edit.",
        "",
        "/// (DER, codeSigning NotBefore cutoff, disabled for signatures made on or",
        "/// after; unix seconds).",
        "#[rustfmt::skip]",
        "pub const ROOTS: &[(&[u8], Option<i64>, Option<i64>)] = &[",
    ]
    opt = lambda v: "None" if v is None else f"Some({v})"
    for sha1, cutoff, disabled in picked:
        lines.append(
            f'    (include_bytes!("../roots/codesign/{sha1}.der"), {opt(cutoff)}, {opt(disabled)}),'
        )
    lines.append("];")
    def table(name, doc, entries, n):
        lines.extend(["", *doc, "#[rustfmt::skip]", f"pub const {name}: &[[u8; {n}]] = &["])
        for e in sorted(entries):
            lines.append("    [" + ", ".join(f"0x{b:02x}" for b in e) + "],")
        lines.append("];")
    table("DISALLOWED_KEYS", ["/// Microsoft's disallowed list (disallowedcert.stl): MD5s of the",
                              "/// subjectPublicKey bits of disallowed keys."], keys, 16)
    table("DISALLOWED_TBS", ["/// Microsoft's disallowed list: SHA-384s of disallowed certificates'",
                             "/// raw TBSCertificate."], tbs, 48)
    RS.write_text("\n".join(lines) + "\n")
    print(f"{len(picked)} roots, {sum(c is not None for _, c, _ in picked)} with a cutoff, "
          f"{sum(d is not None for _, _, d in picked)} with a disable date, "
          f"{len(keys)} disallowed keys, {len(tbs)} disallowed certificates")


if __name__ == "__main__":
    sys.exit(main())
