import re

from bech32 import CHARSET, bech32_decode, bech32_hrp_expand, bech32_polymod, convertbits
from bolt11.utils import msat_to_amount
from coincurve import PublicKey

# LUD-25 Encoding: cp1/ck1/cw1/cs1/cx1 are BIP-350 bech32m (not classic
# bech32 - that's LUD-01's `lnurl_encode` in frontend.py, a different
# checksum constant), each under its own 2-char HRP. The `bech32` dependency
# (already used there) only exposes classic bech32 checksums directly, but
# does export the primitives (bech32_hrp_expand, bech32_polymod, CHARSET,
# convertbits) a bech32m checksum is built from - see BIP-350's reference
# implementation, which this mirrors.
#
# bech32_decode from that same package can't be reused here either: it caps
# the total string at ~90 characters (BIP-173's segwit-address limit). Per
# 25.md's Encoding section, ck1/cs1/cx1 all deliberately exceed that - "the
# same departure BOLT-11 invoices already make from the same base encoding"
# - so decode() below re-implements the length/charset checks without it.
BECH32M_CONST = 0x2BC830A3


def _create_checksum(hrp: str, data: list[int]) -> list[int]:
    values = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _verify_checksum(hrp: str, data: list[int]) -> bool:
    return bech32_polymod(bech32_hrp_expand(hrp) + data) == BECH32M_CONST


def encode(hrp: str, data: bytes) -> str:
    """bech32m-encode `data` under `hrp` (e.g. "cp", "ck", "cs", "cx") - no
    witness-version byte, unlike a segwit address: just the HRP, separator,
    and raw data, per 25.md's Encoding section."""
    values = convertbits(data, 8, 5, True)
    assert values is not None
    combined = values + _create_checksum(hrp, values)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)


def decode(hrp: str, s: str) -> bytes | None:
    """Inverse of encode(). None on any malformed input - wrong HRP, wrong
    checksum, non-charset characters, mixed case, or a non-byte-aligned
    payload - never raises, so callers can treat it like HEX32_PATTERN's
    match/no-match gate."""
    if any(ord(c) < 33 or ord(c) > 126 for c in s):
        return None
    if s.lower() != s and s.upper() != s:
        return None
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        return None
    found_hrp, data_part = s[:pos], s[pos + 1 :]
    if found_hrp != hrp or not all(c in CHARSET for c in data_part):
        return None
    data = [CHARSET.find(c) for c in data_part]
    if not _verify_checksum(found_hrp, data):
        return None
    decoded = convertbits(data[:-6], 5, 8, False)
    if decoded is None:
        return None
    return bytes(decoded)


def _fixed_length_codec(hrp: str, length: int) -> tuple:
    def enc(data: bytes) -> str:
        if len(data) != length:
            raise ValueError(f"{hrp}1... payload must be {length} bytes, got {len(data)}")
        return encode(hrp, data)

    def dec(s: str) -> bytes | None:
        data = decode(hrp, s)
        return data if data is not None and len(data) == length else None

    return enc, dec


# cp1<Q>: a note's 32-byte x-only taproot output key. Decoding a `cp1`,
# `ck1` or `cw1` a request carries is lnurlcashkernel's job (see spend.py);
# this encoder is for this mint's own output (tests, the frontend).
encode_cp1, decode_cp1 = _fixed_length_codec("cp", 32)


# cs1<sig || t>: a 65-byte recoverable signature and the u32 time it was
# signed at, produced by SERVICE - an issuance certificate, never a spend
# authorization on its own. Unlike cp1/cx1, its HRP is not a fixed 2-char
# one: it carries the certificate's own amount_msat the same way a BOLT-11
# invoice's HRP folds in its amount (e.g. "cs10n" for 1000 msat) -
# decoded/encoded via BOLT-11's own amount<>multiplier rules (bolt11.utils),
# per 25.md's Encoding - so a verifier reads the amount straight off the
# certificate, nothing needs to travel alongside it. That variable-width HRP
# is why cs1 can't reuse _fixed_length_codec (built for a fixed 2-char one).
CS1_PAYLOAD_BYTES = 69


def encode_cs1(amount_msat: int, signature: bytes, t: int) -> str:
    """`cs<amount>1...` over r || s || recovery-id || u32 t (LUD-25's
    Encoding): `signature` is the 65-byte recoverable signature, `t` the
    Unix time it was signed at."""
    if len(signature) != 65:
        raise ValueError(f"cs1... signature must be 65 bytes, got {len(signature)}")
    if amount_msat < 1:
        raise ValueError("cs1... amount must be a positive whole number of msat")
    return encode(f"cs{msat_to_amount(amount_msat)}", signature + t.to_bytes(4, "big"))


# BOLT-11's multipliers, as picobitcoin per unit of each: an amount is
# decoded exactly here rather than with bolt11.utils.amount_to_msat, which
# truncates a sub-millisatoshi pico amount ("cs15p") instead of refusing it
_PICO_PER_UNIT = {"": 10**12, "m": 10**9, "u": 10**6, "n": 10**3, "p": 1}
_CS1_AMOUNT = re.compile(r"^([0-9]+)([munp]?)$")


def _cs1_amount_msat(amount: str) -> int | None:
    """The amount a cs1 human-readable part carries, decoded per BOLT-11:
    a positive whole number of millisatoshis, else None - a missing amount,
    zero and any sub-millisatoshi value are refused (LUD-25's Encoding)."""
    match = _CS1_AMOUNT.match(amount)
    if match is None:
        return None
    pico = int(match.group(1)) * _PICO_PER_UNIT[match.group(2)]
    # 1 msat is 10 picobitcoin
    if pico == 0 or pico % 10:
        return None
    return pico // 10


def decode_cs1(s: str) -> tuple[int, bytes, int] | None:
    """Inverse of encode_cs1: (amount_msat, signature, t), or None on any
    malformed input - missing/unparsable "cs<amount>" HRP, bad checksum, a
    payload of any length but 69 bytes, or a recovery-id above 3 - never
    raises, same contract as decode() above. Reimplements decode()'s body
    rather than calling it: that function matches against one fixed,
    already-known `hrp`, but here the HRP itself (specifically, the amount
    encoded in it) is exactly what's being recovered, so it has to be split
    out of `s` before the checksum can even be verified against it."""
    if any(ord(c) < 33 or ord(c) > 126 for c in s):
        return None
    if s.lower() != s and s.upper() != s:
        return None
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        return None
    found_hrp, data_part = s[:pos], s[pos + 1 :]
    if not found_hrp.startswith("cs") or not all(c in CHARSET for c in data_part):
        return None
    amount_msat = _cs1_amount_msat(found_hrp[2:])
    if amount_msat is None:
        return None
    data = [CHARSET.find(c) for c in data_part]
    if not _verify_checksum(found_hrp, data):
        return None
    decoded = convertbits(data[:-6], 5, 8, False)
    # r || s || recovery-id || u32 t, the recovery id 0 to 3 (LUD-25's Encoding)
    if decoded is None or len(decoded) != CS1_PAYLOAD_BYTES or decoded[64] > 3:
        return None
    payload = bytes(decoded)
    return amount_msat, payload[:65], int.from_bytes(payload[65:], "big")


# cx1<chain_code || P>: a share's 65-byte extended public key (LUD-26), P
# compressed, BIP-32's own order - never appears in a mint interaction
# itself, only on a Lightning Address registration (router.py's
# POST/PUT /.well-known/lnurlp/{username}). A payload whose P is not a
# compressed curve point decodes to None: no note could ever be derived
# from it.
encode_cx1, _decode_cx1_bytes = _fixed_length_codec("cx", 65)


def decode_cx1(s: str) -> bytes | None:
    data = _decode_cx1_bytes(s)
    if data is None or data[32] not in (2, 3):
        return None
    try:
        PublicKey(data[32:])
    except ValueError:
        return None
    return data


# the superseded 64-byte cx1<x(P) || chain_code>, from before LUD-26: never
# accepted for a registration any more, only read back off a username
# registered under it (see router._share_on_file)
encode_legacy_cx1, decode_legacy_cx1 = _fixed_length_codec("cx", 64)


def decode_npub(s: str) -> bytes | None:
    """Inverse of NIP-19's npub encoding: classic bech32 (BIP-173, not
    bech32m - Nostr predates BIP-350's checksum), hrp "npub", a 32-byte
    x-only pubkey payload. None on any malformed input - wrong hrp, wrong
    checksum, non-charset characters, mixed case, or a non-32-byte payload
    - never raises, same contract as decode() above. Only ever used on
    POST /p/{username} (see router.upsert_registered_username): this mint
    accepts an npub to serve alongside a registered username on
    nostr.json (NIP-05), the same shape a WALLET would put in a kind 0
    profile's own `nostr` field."""
    hrp, data = bech32_decode(s)
    if hrp != "npub" or data is None:
        return None
    decoded = convertbits(data, 5, 8, False)
    return bytes(decoded) if decoded is not None and len(decoded) == 32 else None
