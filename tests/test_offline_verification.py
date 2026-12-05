import json
import logging
import time
from pathlib import Path

from fastapi.testclient import TestClient

from lnurl_mint import bech32m
from lnurl_mint.config import settings
from lnurl_mint.db import notes
from lnurl_mint.signing import lightning_signed_message_digest, verify_note
from tests.conftest import bearer_id, certified_t, fake_invoice, fresh_secret, k1_id, melt, swap

VECTORS = json.loads((Path(__file__).parent / "vectors" / "25-vectors.json").read_text())


def test_cs1_matches_the_lud25_vectors():
    """Cross-implementation check against 25-vectors.json's certificates
    (luds b071263): an arbitrary SERVICE key certifying one Q at
    mint.example for two amounts at t = 1800000000. The amount, the domain
    and t are all in the signed message; the cs1 payload is r || s ||
    recovery-id || u32 t, its human-readable part the amount."""
    v = VECTORS["certificates"]
    for case in v["cases"]:
        message = f"LNURLcash:{v['domain']}:{case['amount_msat']}:{v['Q']}:{case['t']}"
        assert message == case["message"]
        assert lightning_signed_message_digest(message).hex() == case["digest"]
        assert bech32m.encode_cs1(case["amount_msat"], bytes.fromhex(case["signature"]), case["t"]) == case["cs1"]
        assert bech32m.decode_cs1(case["cs1"]) == (case["amount_msat"], bytes.fromhex(case["signature"]), case["t"])
        assert verify_note(v["mintPubkey"], v["Q"], v["domain"], case["cs1"]) == case["t"]
        # the domain is signed: a certificate never vouches for the note at
        # another mint
        assert verify_note(v["mintPubkey"], v["Q"], "other.example", case["cs1"]) is None
    # the same certificate, its amount written in pico: valid alike
    assert verify_note(v["mintPubkey"], v["Q"], v["domain"], v["same_as_first"]) == v["cases"][0]["t"]
    # recovery-id 4: refused
    assert bech32m.decode_cs1(v["refused"]) is None
    # an amount moved onto another certificate's signature fails: the amount
    # is folded into the signed message, not carried as an unverified label
    first = v["cases"][0]
    forged = bech32m.encode_cs1(21_000_000, bytes.fromhex(first["signature"]), first["t"])
    assert verify_note(v["mintPubkey"], v["Q"], v["domain"], forged) is None


def test_cs1_amounts_parse_as_the_vectors_do():
    """A cs1 amount is a positive whole number of msat, decoded per BOLT-11:
    no amount, zero and sub-msat values are refused."""
    signature = bytes.fromhex(VECTORS["certificates"]["cases"][0]["signature"])
    for hrp, amount_msat in VECTORS["certificates"]["hrp"].items():
        cs1 = bech32m.encode(hrp, signature + (1800000000).to_bytes(4, "big"))
        decoded = bech32m.decode_cs1(cs1)
        assert (decoded[0] if decoded else None) == amount_msat, hrp


def test_a_65_byte_certificate_from_before_timed_certificates_is_refused():
    """luds fd80cdd: a cs1 is 69 bytes, a clean break - every certificate
    issued before is refused."""
    signature = bytes.fromhex(VECTORS["certificates"]["cases"][0]["signature"])
    assert bech32m.decode_cs1(bech32m.encode("cs10n", signature)) is None


def test_the_informational_get_certifies_an_outstanding_note(client: TestClient, node, monkeypatch):
    """Certifying is a MUST (LUD-25): an outstanding note's withdrawRequest
    carries lnurlcash.c, signed by mintPubkey - the node's own identity - at
    this mint's clock's now, never ahead of it."""
    k1, h = fresh_secret()
    client.get(f"/p/cb?amount=5000&comment={h}")
    node.settled.add(next(iter(node.preimages)))
    before = int(time.time())
    cash = client.get(f"/w?k1={k1}").json()["lnurlcash"]
    assert cash["mintPubkey"] == node.pubkey
    t = certified_t(cash["c"], node, h, 5000)
    assert t is not None and before <= t <= int(time.time())
    # looked up by p, the same
    assert certified_t(client.get(f"/w?p={h}").json()["lnurlcash"]["c"], node, h, 5000) is not None


def test_a_swap_certifies_every_p_in_order(client: TestClient, mint_note, node):
    a, b = mint_note(2000), mint_note(3000)
    hs = [fresh_secret()[1] for _ in range(3)]
    data = swap(client, [a, b], hs, [1000, 1500])
    assert data["status"] == "OK", data
    assert [certified_t(c, node, h, amount) is not None for c, h, amount in zip(data["c"], hs, [1000, 1500, 2500])] == [
        True,
        True,
        True,
    ]
    # a certificate names its own note and value only
    assert certified_t(data["c"][0], node, hs[1], 1000) is None
    assert certified_t(data["c"][0], node, hs[0], 1001) is None


def test_a_certificate_does_not_verify_against_another_key(client: TestClient, mint_note, node):
    from coincurve import PrivateKey

    k1 = mint_note(5000)
    _, h = fresh_secret()
    c = swap(client, [k1], [h])["c"][0]
    wrong_pubkey = PrivateKey().public_key.format(compressed=True).hex()
    assert verify_note(wrong_pubkey, bearer_id(h), "testserver", c) is None


def test_a_melt_carries_no_certificate(client: TestClient, node, mint_note):
    k1 = mint_note(5000)
    data = melt(client, k1, fake_invoice(5000))
    assert data["status"] == "OK" and "c" not in data


def test_no_note_is_described_without_a_funding_source(client: TestClient, mint_note, monkeypatch):
    """Without a funding source there is no mintPubkey and no certificate,
    and LUD-25 has a WALLET refuse an uncertified note: it is not described
    at all, rather than described without one."""
    k1 = mint_note(5000)
    assert client.get(f"/w?k1={k1}").json()["maxWithdrawable"] == 5000
    monkeypatch.setattr(settings, "fundingsource_backend", None)
    data = client.get(f"/w?k1={k1}").json()
    assert data["status"] == "ERROR" and "certified" in data["reason"]


def test_a_swap_that_cannot_be_certified_mints_nothing(client: TestClient, mint_note, node, monkeypatch):
    """A note that can't be certified is never minted: the swap fails before
    anything is burned."""

    async def _broken_sign_message(message, config):
        raise ConnectionError("node unreachable")

    k1 = mint_note(5000)
    monkeypatch.setattr("lnurl_mint.signing.sign_message", _broken_sign_message)
    _, h = fresh_secret()
    data = swap(client, [k1], [h])
    assert data["status"] == "ERROR" and "certified" in data["reason"]
    # nothing was burned, nothing minted
    assert notes.note_amount(k1_id(k1)) == 5000
    assert notes.note_state(bearer_id(h)).kind == "unknown"


def test_signing_failure_is_still_logged(client: TestClient, mint_note, node, monkeypatch, caplog):
    # regression: sign_note used to swallow every exception with zero
    # trace anywhere - a persistently broken signing RPC (e.g. a macaroon/
    # rune scoped without signmessage permission) was then indistinguishable
    # from "offline verification just isn't configured", from the logs alone
    async def _broken_sign_message(message, config):
        raise ConnectionError("Not permitted: missing signmessage permission")

    monkeypatch.setattr("lnurl_mint.signing.sign_message", _broken_sign_message)
    k1 = mint_note(5000)
    _, h = fresh_secret()
    with caplog.at_level(logging.WARNING):
        swap(client, [k1], [h])
    assert any("sign_note" in r.message and "missing signmessage permission" in r.message for r in caplog.records)


def test_mint_pubkey_failure_is_logged(client: TestClient, mint_note, node, monkeypatch, caplog):
    async def _broken_fetch_node_info(config):
        raise ConnectionError("connection refused")

    monkeypatch.setattr("lnurl_mint.node.fetch_node_info", _broken_fetch_node_info)
    k1 = mint_note(5000)
    with caplog.at_level(logging.WARNING):
        client.get(f"/w?k1={k1}")
    assert any("mint_pubkey" in r.message and "connection refused" in r.message for r in caplog.records)
