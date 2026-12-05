import logging
import time
from hashlib import sha256

from coincurve import PublicKey, PublicKeyXOnly

from .bech32m import decode_cs1
from .derivation import tagged_hash
from .node import LightningBackendConfig, cached_fetch_node_info, sign_message

# LUD-25 Offline verification: signed via this mint's own funding-source
# identity. For lnd/cln that's the node's signmessage RPC, which always
# wraps the message with this prefix and double-sha256s it before signing -
# not a raw digest over a bespoke scheme, so any tool that already verifies
# a Lightning node's signed messages can verify a note too. Same reuse
# LUD-13 (../luds/13.md) relies on for LNURL-auth seed generation, rather
# than a separate keypair. The spark backend has no signmessage RPC and its
# SDK signs a different (single-sha256) digest it cannot redirect - so
# instead it signs this exact digest locally with a dedicated key derived
# from the wallet's own seed (m/25'/0'/0', see spark._sign_message_spark).
# LUD-25 only RECOMMENDS the node-id key ("SERVICE MAY sign notes with that
# same call"), and a spark wallet's invoices are signed by its SSP anyway;
# a wallet verifies a note by recovering the key from (digest, sig) and
# comparing it to the advertised mintPubkey, which holds for any secp256k1
# key - the spec-digest and wire format below are identical for all three
# backends, only the key differs.
_LIGHTNING_SIGNED_MESSAGE_PREFIX = b"Lightning Signed Message:"
_DOMAIN_TAG = "LNURLcash"


def lightning_signed_message_digest(message: str) -> bytes:
    """The LUD-25 note-signature digest: the standard "Lightning Signed
    Message" double-sha256 wrap (identical to what lnd's and cln's
    signmessage RPCs compute internally, and to what a WALLET recomputes
    to verify a note offline - see verify_note). Shared by the spark
    backend, which unlike lnd/cln has no signmessage RPC to produce it and
    so signs this digest locally with a dedicated seed-derived key (see
    spark._sign_message_spark)."""
    return sha256(sha256(_LIGHTNING_SIGNED_MESSAGE_PREFIX + message.encode()).digest()).digest()


def _message(note_id_hex: str, domain: str, amount_msat: int, t: int) -> str:
    """The message a note's `cs1` certificate commits to, per LUD-25's
    Offline verification: "LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t>",
    `domain` this mint's canonical domain (the string its canonical spend
    transaction commits to, see config.canonical_domain), so a certificate
    never vouches for a note at another mint. `note_id_hex` is the note's
    output key Q, lowercase hex - this mint's own storage id, and exactly
    what the `cp1` a WALLET disclosed decodes to - so a holder can prove
    issuance without revealing the spend, and this mint never needs a
    secret to produce or verify one: it never has one. `t` is the Unix time
    of signing: a certificate attests that Q was outstanding with that value
    at `t` (luds fd80cdd)."""
    return f"{_DOMAIN_TAG}:{domain}:{amount_msat}:{note_id_hex}:{t}"


async def mint_pubkey(config: LightningBackendConfig) -> str | None:
    """This mint's offline-verification signing key (LUD-25 `mintPubkey`) -
    the funding source node's own identity pubkey for lnd/cln (the same
    key it signs BOLT-11 invoices with, so freshly minted and rotated
    notes verify against the same identity, exactly as the spec
    recommends), and for spark the dedicated seed-derived signing key its
    notes are signed with (see spark._lud25_signing_key - a purely local
    derivation, no network round trip). None if no funding source is
    configured or it's unreachable - offline verification is then simply
    unavailable, the same way funding-source-backed features are when
    that's unconfigured."""
    if not config.backend:
        return None
    if config.backend == "spark":
        from .spark import signing_pubkey_hex

        return signing_pubkey_hex(config)
    try:
        info = await cached_fetch_node_info(config)
    except Exception as exc:
        # not raised (offline verification is optional, see this
        # function's own docstring) but must not vanish with zero trace
        # either - see sign_note's own except below for the same reasoning
        logging.warning("mint_pubkey: could not reach %s funding source: %s", config.backend, exc)
        return None
    return info.uri.split("@")[0] if info.uri else None


async def sign_note(
    note_id_hex: str, domain: str, amount_msat: int, config: LightningBackendConfig
) -> tuple[bytes, int] | None:
    """A recoverable signature over (domain, note_id_hex, amount_msat, t)
    per LUD-25's Offline verification, signed by the funding source node's
    own signmessage RPC at `t`, this mint's own clock's now - never ahead of
    it. Returns (r || s || recovery-id, t): the signmessage RPC itself
    returns recovery-id-leading bytes; per LUD-25 those are reordered here
    into r || s || recovery-id, matching raw BOLT11 signatures, and
    bech32m.encode_cs1 appends `t`. `note_id_hex` is the note's output key Q
    - for a swap exactly the `p` a WALLET disclosed, so this mint signs what
    it was given, never a secret it derived itself. None if signing isn't
    possible right now (no funding source, or it's unreachable) - never
    raises; the caller decides what a missing certificate means (LUD-25
    makes certifying every outstanding note a MUST, so router.py refuses to
    describe or mint a note it cannot certify)."""
    if not config.backend:
        return None
    t = int(time.time())
    try:
        r_s, recovery_id = await sign_message(_message(note_id_hex, domain, amount_msat, t), config)
    except Exception as exc:
        # not raised (see this function's own docstring) but must not
        # vanish with zero trace either - a signing RPC that always fails
        # (e.g. a macaroon/rune scoped without signmessage permission)
        # would otherwise look identical to "everything's fine", from the
        # logs alone
        logging.warning("sign_note: could not sign via %s funding source: %s", config.backend, exc)
        return None
    return r_s + bytes([recovery_id]), t


def verify_note(pubkey_hex: str, note_id_hex: str, domain: str, cs1: str) -> int | None:
    """The `t` a `cs1` certificate was signed at, if it verifies against a
    mintPubkey for this note at `domain` - the check a WALLET performs
    offline, by reconstructing the same "Lightning Signed Message" digest
    lnd/cln computed internally when signing, from the amount and `t` the
    cs1 itself carries. None if it does not. `note_id_hex` is the note's
    output key Q, hex - what a real WALLET already has on hand, since it
    generated the note itself. This mint never calls it itself; it exists
    for the test suite to confirm sign_note produces what the spec's
    algorithm expects."""
    decoded = decode_cs1(cs1)
    if decoded is None:
        return None
    amount_msat, signature, t = decoded
    digest = lightning_signed_message_digest(_message(note_id_hex.lower(), domain, amount_msat, t))
    try:
        recovered = PublicKey.from_signature_and_message(signature, digest, hasher=None)
    except Exception:
        return None
    return t if recovered.format(compressed=True).hex() == pubkey_hex.lower() else None


# A Lightning Address registration's ownership proof (LUD-26, router.py's
# POST/PUT/DELETE /.well-known/lnurlp/{username}): a BIP-340 signature by a
# share's own key p (S/a'/2/n'), verified against x(P) of a cx1, over a
# BIP-340 tagged hash (luds 139c239):
#
#   tagged_hash("LNURLcash/register", "<domain>:<username>:<cx1>")      POST, and a PUT's newsig
#   tagged_hash("LNURLcash/update", "<domain>:<username>:<new cx1>")    a PUT's sig, by the key on file
#   tagged_hash("LNURLcash/unregister", "<domain>:<username>")          DELETE, by the key on file
#
# The tag domain-separates each action from the others and from anything
# else a key signs (a note's own spend signs a transaction sighash, never a
# text message); `username` folds in so a proof never applies to another
# name; `domain` (this mint's canonical domain) so a proof captured by one
# mint is never replayed at another; and `cx1` so a proof never puts
# another chain code or parity byte around the same x(P) on file, nor
# redirects an update anywhere else. A note spend itself (ck1/cw1) is
# verified by lnurlcashkernel (see spend.py), never here.
_PROOF_ACTIONS = ("register", "update", "unregister")


def address_proof_digest(action: str, domain: str, username: str, cx1: str | None) -> bytes:
    """The 32-byte digest a LUD-26 ownership proof signs: BIP-340's
    tagged_hash("LNURLcash/<action>", message), message as above, `cx1` in
    lowercase. Raises ValueError for an unknown action, or a register or
    update without a cx1."""
    if action not in _PROOF_ACTIONS:
        raise ValueError(f"unknown proof action {action!r}")
    if action == "unregister":
        message = f"{domain}:{username}"
    else:
        if cx1 is None:
            raise ValueError(f"a {action} proof binds a cx1")
        message = f"{domain}:{username}:{cx1.lower()}"
    return tagged_hash(f"{_DOMAIN_TAG}/{action}".encode(), message.encode())


def verify_register_signature(
    pubkey: bytes, signature_hex: str, action: str, domain: str, username: str, cx1: str | None
) -> bool:
    """Whether `signature_hex` is a valid registration ownership-proof
    Schnorr signature by `pubkey` (an x(P), 32 bytes: the cx1 being
    registered, or the one on file - router._proves picks which) over
    address_proof_digest(action, domain, username, cx1). False (never
    raises) on a malformed signature."""
    try:
        signature = bytes.fromhex(signature_hex.strip())
        digest = address_proof_digest(action, domain, username, cx1)
        return PublicKeyXOnly(pubkey).verify(signature, digest)
    except ValueError:
        return False
