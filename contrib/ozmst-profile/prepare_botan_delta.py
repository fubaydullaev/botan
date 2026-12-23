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
