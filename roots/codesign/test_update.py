"""python3 -I -m unittest discover -s checker/roots/codesign"""
import struct, unittest
import update

CS, SA = "1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.1"


def oid_tlv(dotted):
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


def ekus(*oids):
    body = b"".join(oid_tlv(o) for o in oids)
    return bytes([0x30, len(body)]) + body


def ft(unix):
    return struct.pack("<Q", (unix + 11644473600) * 10_000_000)


class Select(unittest.TestCase):
    def test_eku_absent_means_every_purpose(self):
        self.assertEqual(update.select({}), (None, None))

    def test_eku_without_code_signing_is_skipped(self):
        self.assertIsNone(update.select({9: ekus(SA)}))

    def test_empty_disallow_date_disables_nothing(self):
        # VeriSign Class 3 PCA G5's shape.
        props = {9: ekus(CS, SA), 104: b"", 126: ft(1612137600), 127: ekus(CS, SA)}
        self.assertEqual(update.select(props), (1612137600, None))

    def test_disallow_date_is_kept_not_applied(self):
        self.assertEqual(update.select({9: ekus(CS), 104: ft(1517356800)}), (None, 1517356800))

    def test_scopes_that_leave_out_code_signing_do_not_apply(self):
        props = {9: ekus(CS, SA), 104: ft(1), 122: ekus(SA), 126: ft(2), 127: ekus(SA)}
        self.assertEqual(update.select(props), (None, None))
        props = {9: ekus(CS, SA), 104: ft(1), 122: ekus(CS), 126: ft(2), 127: ekus(CS)}
        self.assertEqual(update.select(props), (2, 1))


class Dates(unittest.TestCase):
    def test_a_date_of_another_shape_stops_generation(self):
        with self.assertRaises(SystemExit):
            update.select({9: ekus(CS), 104: b"\x01\x02"})


TESTDATA = update.HERE / "testdata"
# MD5 of the key of Solarwinds Worldwide, LLC's code-signing certificate
# (serial 0FE973752022A606ADF2A36E345DC0ED, the one that signed SUNBURST).
SOLARWINDS_KEY = bytes.fromhex("b10113a1514b2bc4998e48cffc43d2b2")
# SHA-384 of the TBS of DarkMatter Secure CA (issued by QuoVadis Root CA 2 G3).
DARKMATTER_TBS = bytes.fromhex(
    "6e5ba5a2e61bd0d3831c2caa33ae7ce5c95e92abf0592ff8038ccdbc6b4be61d"
    "3718d1308fe489209d2b283ce4bf8e25"
)


class Disallowed(unittest.TestCase):
    """disallowedcert.stl as fetched on 2026-11-23 (ThisUpdate 2026-10-19)."""

    def stl(self):
        return (TESTDATA / "disallowedcert.stl").read_bytes()

    def test_entries_are_md5_of_the_key_or_sha384_of_the_tbs(self):
        keys, tbs = update.disallowed(self.stl())
        self.assertEqual((len(keys), len(tbs)), (90, 6))
        self.assertIn(SOLARWINDS_KEY, keys)
        self.assertIn(DARKMATTER_TBS, tbs)

    def test_an_entry_of_another_length_stops_generation(self):
        stl = self.stl()
        entry = b"\x30\x12\x04\x10" + SOLARWINDS_KEY
        self.assertEqual(stl.count(entry), 1)
        stl = stl.replace(entry, b"\x30\x12\x04\x0f" + SOLARWINDS_KEY[:15] + b"\x05\x00")
        with self.assertRaises(SystemExit):
            update.disallowed(stl)

    def test_another_subject_algorithm_stops_generation(self):
        stl = self.stl()
        alg = update.oid_der("1.3.6.1.4.1.311.10.11.15")
        self.assertEqual(stl.count(alg), 1)
        with self.assertRaises(SystemExit):
            update.disallowed(stl.replace(alg, alg[:-1] + b"\x03"))

    def test_a_list_for_another_usage_stops_generation(self):
        stl = self.stl()
        usage = update.oid_der("1.3.6.1.4.1.311.10.3.30")
        self.assertEqual(stl.count(usage), 1)
        with self.assertRaises(SystemExit):
            update.disallowed(stl.replace(usage, usage[:-1] + b"\x09"))


class Signature(unittest.TestCase):
    def test_microsofts_signature_verifies(self):
        update.verify_ctl((TESTDATA / "disallowedcert.stl").read_bytes())

    def test_a_changed_byte_stops_generation(self):
        stl = bytearray((TESTDATA / "disallowedcert.stl").read_bytes())
        i = bytes(stl).index(SOLARWINDS_KEY)
        stl[i] ^= 1
        with self.assertRaises(SystemExit):
            update.verify_ctl(bytes(stl))

    def test_the_pinned_root_is_microsoft_root_2010(self):
        self.assertEqual(
            update.hashlib.sha256(update.CTL_ROOT.read_bytes()).hexdigest(),
            update.CTL_ROOT_SHA256,
        )


if __name__ == "__main__":
    unittest.main()
