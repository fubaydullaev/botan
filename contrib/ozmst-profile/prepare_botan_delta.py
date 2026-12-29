"""Generate public direct and delta CRL fixtures for the native Botan PKIX suite."""
import argparse
import ctypes
import json
from pathlib import Path

import test_crl_formats as fixture
from candidate_pki_search import native_digest
from pki_explicit import certificate_fields
from profile_evidence import single, children, point_mul
from prepare_extended_pki import chain_tbs
from reference_compare import curve_tuple
from test_profile_evidence import der, seq


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--digest", type=Path, required=True)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--issuer-controls", action="store_true", help="Generate indirect certificateIssuer controls")
    mode.add_argument("--named-rollover", action="store_true", help="Generate scoped direct and indirect CA rollover cases")
    mode.add_argument("--rollover", action="store_true", help="Output linked CA and CRL signer revocation cases")
    args = parser.parse_args()
    fixture.DIGEST = native_digest(args.digest, False)
    fixture.SIGNER = ctypes.CDLL(str(args.signer.resolve()))
    fixture.SIGNER.crypto_ozmst286_alg2_domain_new.argtypes = [
        ctypes.c_void_p] * 4 + [ctypes.c_uint] + [ctypes.c_void_p] * 2
    fixture.SIGNER.crypto_ozmst286_alg2_domain_new.restype = ctypes.c_void_p
    fixture.SIGNER.crypto_ozmst286_alg2_domain_free.argtypes = [ctypes.c_void_p]
    fixture.SIGNER.crypto_ozmst286_alg2_domain_free.restype = None
    fixture.SIGNER.crypto_ozmst286_alg2_sign.argtypes = [ctypes.c_void_p] * 4
    fixture.SIGNER.crypto_ozmst286_alg2_sign.restype = ctypes.c_int
    source = json.loads((Path(__file__).parent / "multi-specimens.json").read_text())
    rows = []
    for group in source["groups"]:
        profile = source["profiles"][group["profile"]]
        root, ca, leaf, _ = map(bytes.fromhex, group["certs"])
        issuer = certificate_fields(ca)["subject"]
        serial = int.from_bytes(single(certificate_fields(leaf)["serial"])[1], "big")
        def sign(**kw):
            return fixture.sign_crl(profile, issuer, 2, serial=serial, **kw).hex()
        p, a, _, _, gx, gy, _ = curve_tuple(profile["curve"])
        def point(scalar):
            return point_mul(scalar, (gx, gy), p, a)
        def add_extension(tbs, extension):
            fields = children(single(tbs))
            extensions = children(children(fields[-1], 163)[0])
            return seq(*(field[2] for field in fields[:-1]),
                       der(163, seq(*(ext[2] for ext in extensions), extension)))
        root_subject = certificate_fields(root)["subject"]
        ca_serial = int.from_bytes(single(certificate_fields(ca)["serial"])[1],"big")
        leaf_subject = certificate_fields(leaf)["subject"]
        if args.named_rollover or args.issuer_controls:
            from prepare_named_rollover import named_row
            rows.append(named_row(profile, issuer, leaf_subject, point, add_extension, args.issuer_controls))
            continue
        if args.rollover:
            # Synthetic values only. The two CAs have identical distinguished names.
            original_id = b"original fixture key"
            replacement_id = b"replacement fixture key"

            def certificate(serial_no, key, subject_id, is_ca):
                body = chain_tbs(profile, serial_no, issuer, issuer if is_ca else leaf_subject,
                                 point(key), is_ca, 1 if is_ca else None)
                body = add_extension(body, fixture.extension("2.5.29.14", der(4, subject_id)))
                body = add_extension(body, fixture.extension("2.5.29.35", seq(der(128, original_id))))
                # Both the leaf and the cross-certificate advertise deltas.
                # The reserved .invalid URI is never fetched by the tests.
                if serial_no != 101:
                    name = der(160, der(160, der(134, b"http://rollover.invalid/delta.crl")))
                    body = add_extension(body, fixture.extension("2.5.29.46", seq(seq(name))))
                return fixture.sign_object(profile, 1, body).hex()

            def signed(number, serial_no=302, reason=None, base=None, mask=None, signer=2, aki=replacement_id,
                       extra=b""):
                scope = b"" if mask is None else fixture.extension(
                    "2.5.29.28", seq(der(131, bytes.fromhex(mask))), True)
                return fixture.sign_crl(profile, issuer, signer, serial=serial_no, reason=reason, number=number,
                                 base=base, aki=aki, extra=scope + extra).hex()

            first, second = "0378", "070780"
            rows.append("|".join([
                certificate(101, 1, original_id, True),
                certificate(201, 2, replacement_id, True),
                certificate(302, 3, b"previous fixture leaf", False),
                signed(10), signed(11, reason=1, base=10),
                signed(11, 201, reason=2, base=10), signed(11, 201, reason=2),
                signed(10, reason=6), signed(11, reason=8, base=10),
                signed(10, mask=first), signed(11, mask=second),
                signed(10, reason=1, mask=first), signed(10, 201, reason=2, mask=first),
                signed(12, base=11, reason=5, mask=second),
                signed(12, base=10, reason=1, mask=first),
                signed(12, 201, base=10, reason=2, mask=first),
                signed(11, base=10, reason=1, signer=3),
                signed(11, base=10, reason=1, aki=original_id, signer=1),
                signed(9, signer=1, aki=original_id),
                signed(15, 201, reason=2, signer=1, aki=original_id),
                signed(14, 201, reason=2, signer=1, aki=original_id, base=9),
                signed(16, extra=fixture.extension("2.5.29.28", seq(der(129, b"\xff")), True)),
                signed(16, extra=fixture.extension("2.5.29.28", seq(der(130, b"\xff")), True)),
                signed(11, base=10, reason=8, signer=3),
                signed(12, base=10, reason=8, mask=first),
                signed(11, base=10, reason=8, aki=original_id, signer=1),
                signed(11, base=10, reason=8),
                signed(12, reason=5, base=10, mask=second),
                signed(9, 201, reason=2, signer=1, aki=original_id),
                signed(10, reason=1),
                signed(11, base=10, reason=8, mask=second),
                signed(10, reason=6, mask=second),
                signed(11, base=10, reason=8, mask=second, signer=3),
                signed(12, 201, reason=5, base=11, mask=second),
                signed(12, 201, reason=6, base=11, mask=second),
                signed(10, 201, reason=6),
                signed(11, 201, reason=8, base=10),
            ]))
            continue
        constraints = seq(der(160, seq(der(130,b"example.test"))),
                          der(161, seq(der(130,b"blocked.example.test"))))
        ca_tbs = add_extension(chain_tbs(profile,ca_serial,root_subject,issuer,point(2),True,0),
                               fixture.extension("2.5.29.30",constraints,True))
        name_ca = fixture.sign_object(profile,1,ca_tbs).hex()
        names = []
        for dns in (b"service.example.test", b"blocked.example.test", b"outside.test"):
            leaf_tbs = add_extension(chain_tbs(profile,serial,issuer,leaf_subject,point(3),False),
                                     fixture.extension("2.5.29.17",seq(der(130,dns))))
            names.append(fixture.sign_object(profile,2,leaf_tbs).hex())
        first_scope = fixture.extension("2.5.29.28", seq(der(131, bytes.fromhex("0378"))), True)
        second_scope = fixture.extension("2.5.29.28", seq(der(131, bytes.fromhex("070780"))), True)
        rows.append("|".join([
            root.hex(), ca.hex(), leaf.hex(), group["crls"][0],
            sign(number=10, reason=6), sign(number=11, base=10, reason=8),
            sign(number=11, base=10, reason=1), sign(number=12, base=11, reason=8),
            sign(number=11, base=10, reason=8, aki=b"wrong authority"),
            sign(number=10, reason=1), sign(number=10),
            sign(number=11, base=10, reason=8, revocation_time=b"261223000000Z"),
            sign(number=10, reason=8),
            name_ca, *names,
            sign(number=20, extra=first_scope), sign(number=21, extra=second_scope),
            sign(number=20, reason=1, extra=first_scope),
        ]))
    if len(rows) != 20:
        raise RuntimeError("Unexpected public fixture inventory")
    args.output.write_text("\n".join(rows) + "\n", encoding="ascii")


if __name__ == "__main__":
    main()
