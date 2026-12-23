"""Create public signed paths with many-to-many policy mappings (RFC 9618)."""
import argparse
import ctypes
import json
from pathlib import Path

import test_crl_formats as fixture
from candidate_pki_search import native_digest
from prepare_extended_pki import chain_tbs
from prepare_pki_exchange import name
from profile_evidence import children, point_mul, single
from reference_compare import curve_tuple
from test_profile_evidence import der, seq, encode_oid

DEPTH = 10
WIDTH = 8
PREFIX = "1.3.6.1.4.1.32473.99"


def add_extensions(tbs, *extra):
    fields = children(single(tbs))
    extensions = children(children(fields[-1], 163)[0])
    return seq(*(field[2] for field in fields[:-1]),
               der(163, seq(*(ext[2] for ext in extensions), *extra)))


def policies(depth):
    return [f"{PREFIX}.{depth}.{index}" for index in range(1, WIDTH + 1)]


def generate(profile):
    p, a, _, _, gx, gy, _ = curve_tuple(profile["curve"])
    point = lambda scalar: point_mul(scalar, (gx, gy), p, a)
    root_name = name("Public policy stress root")
    root = fixture.sign_object(profile, 1, chain_tbs(profile, 1, root_name, root_name,
                                                        point(1), True, DEPTH))
    path = [root]
    issuer = root_name
    for depth in range(1, DEPTH + 1):
        subject = name(f"Public policy stress CA {depth}")
        tbs = chain_tbs(profile, depth + 1, issuer, subject, point(2), True, DEPTH - depth)
        asserted = seq(*(seq(encode_oid(oid)) for oid in policies(depth)))
        mapping = seq(*(seq(encode_oid(left), encode_oid(right))
                        for left in policies(depth) for right in policies(depth + 1)))
        tbs = add_extensions(tbs, fixture.extension("2.5.29.32", asserted, True),
                             fixture.extension("2.5.29.33", mapping, True))
        path.append(fixture.sign_object(profile, 1 if depth == 1 else 2, tbs))
        issuer = subject
    target = name("Public policy stress leaf")
    tbs = chain_tbs(profile, DEPTH + 2, issuer, target, point(3), False)
    tbs = add_extensions(tbs, fixture.extension("2.5.29.32",
                         seq(seq(encode_oid(policies(DEPTH + 1)[0]))), True))
    path.append(fixture.sign_object(profile, 2, tbs))
    return "|".join(cert.hex() for cert in reversed(path))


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
    manifest = json.loads((Path(__file__).parent / "multi-specimens.json").read_text())
    rows = [generate(profile) for profile in manifest["profiles"].values()]
    if len(rows) != 4:
        raise RuntimeError("Expected four synthetic domains")
    args.output.write_text("\n".join(rows) + "\n", encoding="ascii")


if __name__ == "__main__":
    main()
