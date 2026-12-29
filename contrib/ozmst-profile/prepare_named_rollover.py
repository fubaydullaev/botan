"""Generate synthetic signed CRLs for named and delegated rollover tests."""
import test_crl_formats as fixture
from prepare_extended_pki import chain_tbs
from test_profile_evidence import der, seq, encode_oid
from prepare_pki_exchange import alg, integer

ORIGINAL = b"original fixture key"
REPLACEMENT = b"replacement fixture key"
DELEGATE = b"indirect fixture key"
LEAF = 302
LINK = 201
SIGNER = 401


def name(text):
    return seq(der(49, seq(encode_oid("2.5.4.3"), der(12, text))))


def distribution(uri):
    return der(160, der(160, der(134, b"http://rollover.invalid/" + uri)))


def named_row(profile, issuer, leaf_subject, point, add_extension, issuer_controls=False):
    signer_dn = name(b"Indirect synthetic CRL issuer")
    foreign = name(b"Unrelated synthetic issuer")

    def certificate(number, key, subject, authority, usage, uri, delegate=None):
        ca = number in (101, LINK)
        body = chain_tbs(profile, number, issuer, subject, point(key), ca, 1 if ca else None)
        if usage:
            body = add_extension(body, fixture.extension("2.5.29.15", der(3, usage), True))
        subject_id = {1: ORIGINAL, 2: REPLACEMENT, 3: b"leaf fixture key", 4: DELEGATE}[key]
        body = add_extension(body, fixture.extension("2.5.29.14", der(4, subject_id)))
        body = add_extension(body, fixture.extension("2.5.29.35", seq(der(128, authority))))
        if uri:
            crl_issuer = der(162, der(164, delegate)) if delegate else b""
            dp = seq(distribution(uri), crl_issuer)
            body = add_extension(body, fixture.extension("2.5.29.31", seq(dp)))
            body = add_extension(body, fixture.extension("2.5.29.46", seq(dp)))
        return fixture.sign_object(profile, 2 if authority == REPLACEMENT else 1, body).hex()

    def status(key, uri, number=10, serial=LEAF, reason=None, base=None, mask=None,
               entry_issuer=None, indirect=False, signing_key=None, scope_flag=None, inherit=False, marker=None):
        dn = signer_dn if key == 4 else issuer
        aki = {1: ORIGINAL, 2: REPLACEMENT, 4: DELEGATE}[key]
        scope = distribution(uri)
        if scope_flag is not None:
            scope += der(scope_flag, b"\xff")
        if mask:
            scope += der(131, bytes.fromhex(mask))
        if indirect:
            scope += der(132, b"\xff")
        idp = fixture.extension("2.5.29.28", seq(scope), True)
        entries = b""
        if reason is not None:
            extensions = fixture.extension("2.5.29.21", der(10, bytes([reason])))
            if marker == "noncritical":
                extensions += fixture.extension("2.5.29.29", seq(der(164, issuer)))
            elif marker == "no-dn":
                extensions += fixture.extension("2.5.29.29", seq(der(130, b"issuer.invalid")), True)
            elif marker == "ambiguous":
                extensions += fixture.extension("2.5.29.29", seq(der(164, foreign), der(164, issuer)), True)
            elif marker == "unknown":
                extensions += fixture.extension("1.3.6.1.4.1.32473.99.9", der(5, b""), True)
            if entry_issuer:
                extensions += fixture.extension("2.5.29.29", seq(der(164, entry_issuer)), True)
            date = der(23, b"261220000000Z")
            if marker in ("duplicate", "collision"):
                first_issuer = foreign if marker == "collision" else issuer
                def item(dn):
                    scope = fixture.extension("2.5.29.29", seq(der(164, dn)), True)
                    return seq(integer(serial), date, seq(extensions + scope))
                entries = seq(item(first_issuer), item(issuer))
            elif inherit:
                # The following entry has no certificateIssuer. It inherits
                # the issuer of the previous entry even when serials collide.
                previous = seq(integer(99), date, seq(extensions))
                current = seq(integer(serial), date, seq(fixture.extension("2.5.29.21", der(10, bytes([reason])))))
                entries = seq(previous, current)
            else:
                entries = seq(seq(integer(serial), date, seq(extensions)))
        exts = fixture.extension("2.5.29.20", integer(number))
        if base is not None:
            exts += fixture.extension("2.5.29.27", integer(base), True)
        exts += fixture.extension("2.5.29.35", seq(der(128, aki))) + idp
        body = seq(integer(1), alg(profile["pki"]["signature"]), dn,
                   der(23, b"261221000000Z"), der(23, b"261231000000Z"), entries, der(160, seq(exts)))
        return fixture.sign_object(profile, signing_key or key, body).hex()

    def delegated(**kwargs):
        return status(4, b"delegated", indirect=True, **kwargs)

    def direct(**kwargs):
        return status(2, b"previous", **kwargs)

    first, second = "0378", "070780"
    if issuer_controls:
        # Keep the same seven certificate indices as the named corpus.
        return "|".join([
            certificate(101, 1, issuer, ORIGINAL, None, None),
            certificate(LINK, 2, issuer, ORIGINAL, None, b"link"),
            certificate(LEAF, 3, leaf_subject, ORIGINAL, None, b"previous"),
            certificate(LEAF, 3, leaf_subject, ORIGINAL, None, b"delegated", signer_dn),
            certificate(SIGNER, 4, signer_dn, REPLACEMENT, b"\x01\x02", b"signer"),
            certificate(SIGNER, 4, signer_dn, REPLACEMENT, b"\x07\x80", b"signer"),
            certificate(LEAF, 3, leaf_subject, ORIGINAL, None, b"delegated", foreign),
            status(1, b"link"), status(2, b"signer"),
            delegated(reason=1, marker="noncritical"),
            delegated(reason=1, marker="no-dn"),
            delegated(reason=1, marker="ambiguous"),
            delegated(reason=1, entry_issuer=issuer, marker="unknown"),
            delegated(reason=1, marker="duplicate"),
            delegated(reason=1, marker="collision"),
            delegated(reason=1, marker="noncritical", inherit=True),
            delegated(reason=1, entry_issuer=issuer, marker="unknown", inherit=True),
            delegated(reason=1, entry_issuer=foreign),
            delegated(reason=1, entry_issuer=issuer),
            delegated(),
            delegated(reason=1, number=11, base=10, marker="ambiguous"),
        ])

    return "|".join([
        certificate(101, 1, issuer, ORIGINAL, None, None),
        certificate(LINK, 2, issuer, ORIGINAL, None, b"link"),
        certificate(LEAF, 3, leaf_subject, ORIGINAL, None, b"previous"),
        certificate(LEAF, 3, leaf_subject, ORIGINAL, None, b"delegated", signer_dn),
        certificate(SIGNER, 4, signer_dn, REPLACEMENT, b"\x01\x02", b"signer"),
        certificate(SIGNER, 4, signer_dn, REPLACEMENT, b"\x07\x80", b"signer"),
        certificate(LEAF, 3, leaf_subject, ORIGINAL, None, b"delegated", foreign),
        status(1, b"link"), status(1, b"link", serial=LINK, reason=2),
        status(2, b"signer"), status(2, b"signer", serial=SIGNER, reason=1),
        direct(), direct(reason=1), direct(number=11, reason=1, base=10),
        direct(mask=first), direct(mask=second),
        status(2, b"other"), status(1, b"other"),
        delegated(), delegated(reason=1, entry_issuer=issuer),
        delegated(reason=1, entry_issuer=foreign),
        delegated(number=11, base=10, reason=1, entry_issuer=issuer),
        delegated(number=11, base=10, reason=1, entry_issuer=foreign),
        status(4, b"delegated"), status(4, b"other", indirect=True),
        delegated(mask=first), delegated(mask=second),
        delegated(reason=1, mask=first, entry_issuer=issuer),
        delegated(reason=1, entry_issuer=issuer, signing_key=3),
        status(1, b"link", number=11, base=10, serial=LINK, reason=2),
        status(2, b"signer", number=11, base=10, serial=SIGNER, reason=1),
        delegated(reason=1),
        direct(scope_flag=129), direct(scope_flag=130),
        delegated(reason=1, entry_issuer=issuer, inherit=True),
        delegated(reason=1, entry_issuer=foreign, inherit=True),
        delegated(reason=1, entry_issuer=issuer, inherit=True, number=11, base=10),
        delegated(reason=1, entry_issuer=foreign, inherit=True, number=11, base=10),
        status(4, b"other", number=11, base=10, reason=1, indirect=True, entry_issuer=issuer),
        status(2, b"other", number=11, base=10, reason=1),
    ])
