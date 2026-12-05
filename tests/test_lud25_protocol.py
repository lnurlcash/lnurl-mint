"""LUD-25 as of luds b071263 (lnurlcash-conformance 0.19.0): the lnurlcash
object, quoted mint credits, free form-POST swaps, melt bounds, note states,
retries and unguessable verify URLs."""

import json
from hashlib import sha256
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lnurl_mint.config import Settings, canonical_domain, settings
from lnurl_mint.db import MINT_INVOICE_EXPIRY_SECONDS, notes
from tests.conftest import (
    FakeNode,
    bearer_id,
    fake_invoice,
    fresh_secret,
    k1_id,
    melt,
    swap,
    verify_path,
)

VECTORS = json.loads((Path(__file__).parent / "vectors" / "25-vectors.json").read_text())


def _settle_last(node: FakeNode) -> None:
    node.settled.add(sha256(node.last_preimage).hexdigest())


# ---- vectors ----


def test_mint_credits_whole_msat_as_the_vectors_do():
    for case in VECTORS["fees"]["mint"]:
        s = Settings.model_construct(base_fee_msat=case["base_msat"], fee_ppm=case["ppm"])
        credit = s.mint_credit_msat(case["amount_msat"])
        if case.get("error"):
            # refused "insufficient value": under LUD-25's 1000 msat floor
            assert credit < 1000, case
        else:
            assert credit == case["credited_msat"], case


def test_melt_bounds_are_the_vectors():
    from lnurl_mint.router import melt_bounds

    for case in VECTORS["fees"]["melt"]:
        assert melt_bounds(case["value_msat"]) == (case["minWithdrawable"], case["maxWithdrawable"]), case


def test_domains_are_canonical():
    for link, domain in VECTORS["domains"]["cases"].items():
        if link.lower().startswith(("http", "lnurlw")):
            assert canonical_domain(link) == domain, link
            if link.startswith("http"):
                s = Settings.model_construct(base_url=link, onion_url=None)
                assert s.spend_domains() == [domain]


# ---- the lnurlcash object ----


def test_the_mint_payrequest_carries_one_lnurlcash_object(client: TestClient, node: FakeNode, monkeypatch):
    monkeypatch.setattr(settings, "base_fee_msat", 1000)
    monkeypatch.setattr(settings, "fee_ppm", 2000)
    for name in ("mint", "_", settings.username):
        data = client.get(f"/.well-known/lnurlp/{name}").json()
        assert data["commentAllowed"] == 64
        assert data["lnurlcash"] == {
            "withdrawLink": "http://testserver/w",
            "mintPubkey": node.pubkey,
            "fees": {"base_msat": 1000, "ppm": 2000},
        }
        assert "withdrawLink" not in data and "mintPubkey" not in data
        # the fees are no metadata token any more
        assert "Mint fees" not in data["metadata"]
        assert data["callback"] == "http://testserver/p/cb"


def test_a_free_mint_says_so_with_zeros(client: TestClient):
    assert client.get("/.well-known/lnurlp/mint").json()["lnurlcash"]["fees"] == {"base_msat": 0, "ppm": 0}


def test_min_sendable_clears_the_credit_floor(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "min_mint_msat", 0)
    monkeypatch.setattr(settings, "min_sendable_msat", 1)
    monkeypatch.setattr(settings, "base_fee_msat", 1500)
    assert client.get("/.well-known/lnurlp/mint").json()["minSendable"] == 2500


# ---- minting ----


def test_a_mint_invoice_quotes_its_credit_and_holds_its_note_pending(client: TestClient, node: FakeNode, monkeypatch):
    monkeypatch.setattr(settings, "base_fee_msat", 1000)
    monkeypatch.setattr(settings, "fee_ppm", 2000)
    monkeypatch.setattr(settings, "verify_enabled", True)
    k1, h = fresh_secret()
    invoice = client.get(f"/p/cb?amount=100000&comment={h}").json()
    # 100000 - 1000 - 200: whole msat, never rounded to a sat
    assert invoice["lnurlcash"] == {"credit": 98800}
    # the same request again is a retry: the same invoice and verify
    assert client.get(f"/p/cb?amount=100000&comment={h}").json() == invoice
    # another amount for the same note: pending, as is a swap's p naming it
    assert client.get(f"/p/cb?amount=200000&comment={h}").json() == {"status": "ERROR", "reason": "pending"}
    assert client.get(f"/w?p={h}").json()["maxWithdrawable"] == 0
    # unguessable verify: a random token, never the payment hash
    token = invoice["verify"].rsplit("/", 1)[1]
    payment_hash = sha256(node.last_preimage).hexdigest()
    assert token != payment_hash and len(token) == 32
    assert client.get(f"/verify/{payment_hash}").json()["status"] == "ERROR"
    assert client.get(verify_path(invoice["verify"])).json()["settled"] is False
    _settle_last(node)
    note = client.get(f"/w?k1={k1}").json()
    assert (note["minWithdrawable"], note["maxWithdrawable"]) == (98000, 98800)
    assert note["payLink"] == "http://testserver/.well-known/lnurlp/mint"
    assert note["lnurlcash"]["fees"] == {"base_msat": 1000, "ppm": 2000}
    # outstanding now: a mint comment naming it is already in use
    assert client.get(f"/p/cb?amount=100000&comment={h}").json()["reason"] == "already in use"
    assert client.get(verify_path(invoice["verify"])).json()["settled"] is True


def test_a_mint_under_1000_msat_is_insufficient_value(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "base_fee_msat", 1500)
    monkeypatch.setattr(settings, "min_sendable_msat", 1)
    _, h = fresh_secret()
    assert client.get(f"/p/cb?amount=2499&comment={h}").json() == {
        "status": "ERROR",
        "reason": "insufficient value",
    }
    assert "pr" in client.get(f"/p/cb?amount=2500&comment={h}").json()


def test_mint_invoices_expire_after_an_hour_and_burn_their_note(client: TestClient, node: FakeNode):
    _, h = fresh_secret()
    client.get(f"/p/cb?amount=5000&comment={h}")
    payment_hash = sha256(node.last_preimage).hexdigest()
    assert node.expiries[payment_hash] == MINT_INVOICE_EXPIRY_SECONDS
    with notes.conn:
        notes.conn.execute("UPDATE mints SET created_at = 1 WHERE payment_hash = ?", (payment_hash,))
    # expired unpaid: its Q is burned, never credited or reissued
    assert notes.note_state(bearer_id(h)).kind == "burned"
    assert client.get(f"/w?p={h}").json()["maxWithdrawable"] == 0
    assert client.get(f"/p/cb?amount=5000&comment={h}").json()["reason"] == "already in use"


def test_a_note_never_credited_is_exactly_unknown_note(client: TestClient):
    k1, h = fresh_secret()
    assert client.get(f"/w?k1={k1}").json() == {"status": "ERROR", "reason": "unknown note"}
    assert client.get(f"/w?p={h}").json() == {"status": "ERROR", "reason": "unknown note"}
    assert melt(client, k1, fake_invoice(5000)) == {"status": "ERROR", "reason": "unknown note"}
    _, out = fresh_secret()
    assert swap(client, [k1], [out]) == {"status": "ERROR", "reason": "unknown note"}


# ---- redeeming ----


def test_the_informational_request_never_burns(client: TestClient, mint_note):
    k1 = mint_note(5000)
    for _ in range(3):
        data = client.get(f"/w?k1={k1}&amount=1&c=cs1junk").json()
        assert data["maxWithdrawable"] == 5000 and data["k1"] == k1
    assert "k1" not in client.get(f"/w?p={sha256(bytes.fromhex(k1)).hexdigest()}").json()


def test_a_msat_remainder_melts_from_whole_satoshis(client: TestClient, node: FakeNode, mint_note):
    k1 = mint_note(10_000)
    _, h = fresh_secret()
    k1b, hb = fresh_secret()
    swap(client, [k1], [h, hb], [1500])
    data = client.get(f"/w?k1={k1b}").json()
    assert (data["minWithdrawable"], data["maxWithdrawable"]) == (8000, 8500)
    # under the floor or over the value: refused, the note untouched
    assert "8000 to 8500" in melt(client, k1b, fake_invoice(7999))["reason"]
    assert melt(client, k1b, fake_invoice(8501))["status"] == "ERROR"
    # a whole-sat invoice from the floor: the mint keeps the remainder
    pr = fake_invoice(8000)
    assert melt(client, k1b, pr)["status"] == "OK"
    assert node.paid == [pr]
    assert client.get(f"/w?k1={k1b}").json()["maxWithdrawable"] == 0


def test_an_amountless_pr_is_paid_the_notes_value(client: TestClient, node: FakeNode, mint_note):
    k1 = mint_note(5000)
    assert melt(client, k1, fake_invoice(None))["status"] == "OK"
    assert node.last_amount_msat == 5000
    # an invoice with an amount is paid as it says
    k1 = mint_note(5000)
    assert melt(client, k1, fake_invoice(5000))["status"] == "OK"
    assert node.last_amount_msat is None


def test_spends_are_never_cached(client: TestClient, mint_note):
    k1 = mint_note(5000)
    for response in (
        client.get(f"/w?k1={k1}"),
        client.get(f"/w/cb?k1={k1}"),
        client.post("/w/cb", content="k1=x", headers={"Content-Type": "application/x-www-form-urlencoded"}),
        client.post("/p/someone", content="k1=x"),
    ):
        assert response.headers["cache-control"] == "no-store"
    assert "cache-control" not in client.get("/.well-known/lnurlp/mint").headers


def test_a_swap_answers_cors_on_its_post(client: TestClient, mint_note):
    # with an Origin header, and without one (LUD-25: a MUST on a swap's answer)
    for origin in ({"Origin": "https://wallet.example"}, {}):
        k1, (_, h) = mint_note(5000), fresh_secret()
        response = client.post(
            "/w/cb", content=f"k1={k1}&p={h}", headers={"Content-Type": "application/x-www-form-urlencoded", **origin}
        )
        assert response.json()["status"] == "OK", response.text
        assert response.headers["access-control-allow-origin"] == "*"


def test_a_swap_by_get_and_a_melt_by_post_are_refused(client: TestClient, mint_note):
    k1 = mint_note(5000)
    _, h = fresh_secret()
    # the old GET rotate: refused, nothing burned
    assert client.get(f"/w/cb?k1={k1}&p1={h}").json()["status"] == "ERROR"
    assert client.get(f"/w/cb?k1={k1}&p={h}").json()["status"] == "ERROR"
    assert swap(client, [k1], [h], pr=fake_invoice(5000))["status"] == "ERROR"
    assert client.get(f"/w?k1={k1}").json()["maxWithdrawable"] == 5000
    # a melt spends exactly one k1
    other = fresh_secret()[0]
    assert "exactly one" in client.get(f"/w/cb?k1={k1}&k1={other}&pr={fake_invoice(5000)}").json()["reason"]


def test_rotate_burns_and_answers_a_retry_with_the_same_result(client: TestClient, mint_note):
    k1 = mint_note(5000)
    k1b, h = fresh_secret()
    first = swap(client, [k1], [h])
    assert first["status"] == "OK" and len(first["c"]) == 1
    # the same swap again: its original answer
    again = swap(client, [k1], [h])
    assert again["status"] == "OK" and len(again["c"]) == 1
    # the same note into another p: already in use
    assert swap(client, [k1], [fresh_secret()[1]]) == {"status": "ERROR", "reason": "already in use"}
    # burned: worth 0 with no certificate
    burned = client.get(f"/w?k1={k1}").json()
    assert burned["maxWithdrawable"] == 0 and "c" not in burned["lnurlcash"]
    assert client.get(f"/w?k1={k1b}").json()["maxWithdrawable"] == 5000


def test_a_swap_splits_free_into_any_number_of_msat_notes(client: TestClient, mint_note, monkeypatch):
    a, b = mint_note(4000), mint_note(3000)
    # a mint fee is charged when value enters, never on a swap
    monkeypatch.setattr(settings, "base_fee_msat", 1000)
    hs = [fresh_secret() for _ in range(4)]
    data = swap(client, [a, b], [h for _, h in hs], [1, 1500, 999])
    assert data["status"] == "OK" and len(data["c"]) == 4
    values = [client.get(f"/w?k1={k1}").json()["maxWithdrawable"] for k1, _ in hs]
    # swaps are free: the last p is the rest, 7000 - 2500
    assert values == [1, 1500, 999, 4500]
    # merged back into one, no refund and no fee
    k1m, hm = fresh_secret()
    assert swap(client, [k1 for k1, _ in hs], [hm])["status"] == "OK"
    assert client.get(f"/w?k1={k1m}").json()["maxWithdrawable"] == 7000


def test_swap_bounds(client: TestClient, mint_note, monkeypatch):
    k1 = mint_note(5000)
    h1, h2 = fresh_secret()[1], fresh_secret()[1]
    # one fewer amount than p
    assert swap(client, [k1], [h1, h2])["status"] == "ERROR"
    assert swap(client, [k1], [h1], [1000])["status"] == "ERROR"
    # a positive whole number of msat
    for bad in ("0", "-1", "1.5", "x"):
        form = f"k1={k1}&p={h1}&p={h2}&amount={bad}"
        response = client.post("/w/cb", content=form, headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert response.json()["status"] == "ERROR", bad
    # the last p under 1000 msat
    assert swap(client, [k1], [h1, h2], [4001]) == {"status": "ERROR", "reason": "insufficient value"}
    assert swap(client, [k1], [h1, h2], [4000])["status"] == "OK"
    assert swap(client, [], [h1])["status"] == "ERROR"
    assert swap(client, [k1], [])["status"] == "ERROR"


def test_too_many_k1_and_too_many_p(client: TestClient, mint_note, monkeypatch):
    monkeypatch.setattr(settings, "max_k1s", 2)
    k1 = mint_note(5000)
    k1s = [k1, fresh_secret()[0], fresh_secret()[0]]
    assert swap(client, k1s, [fresh_secret()[1]]) == {"status": "ERROR", "reason": "too many k1"}
    ps = [fresh_secret()[1] for _ in range(3)]
    assert swap(client, [k1], ps, [1000, 1000]) == {"status": "ERROR", "reason": "too many p"}


def test_one_note_spent_twice_is_no_merge(client: TestClient, mint_note):
    k1 = mint_note(5000)
    _, h = fresh_secret()
    data = swap(client, [k1, k1.upper()], [h])
    assert data["status"] == "ERROR"
    assert client.get(f"/w?k1={k1}").json()["maxWithdrawable"] == 5000


def test_every_p_is_its_own_note(client: TestClient, mint_note):
    """Compared decoded: a cp1 and its hex h are one note."""
    from lnurl_mint import bech32m

    k1 = mint_note(5000)
    _, h = fresh_secret()
    cp1 = bech32m.encode_cp1(bytes.fromhex(bearer_id(h)))
    assert swap(client, [k1], [h, cp1], [2000])["status"] == "ERROR"
    assert client.get(f"/w?k1={k1}").json()["maxWithdrawable"] == 5000


def test_outputs_must_be_unknown(client: TestClient, node: FakeNode, mint_note):
    held = mint_note(5000)
    k1 = mint_note(5000)
    # outstanding: already in use
    assert swap(client, [k1], [sha256(bytes.fromhex(held)).hexdigest()])["reason"] == "already in use"
    # named by an open mint invoice: pending
    _, h = fresh_secret()
    client.get(f"/p/cb?amount=5000&comment={h}")
    assert swap(client, [k1], [h])["reason"] == "pending"
    assert client.get(f"/w?k1={k1}").json()["maxWithdrawable"] == 5000


def test_sunset_refuses_splits_but_not_rotates(client: TestClient, mint_note, monkeypatch):
    k1 = mint_note(5000)
    monkeypatch.setattr(settings, "sunset_mint", True)
    h1, h2 = fresh_secret()[1], fresh_secret()[1]
    assert "sunsetting" in swap(client, [k1], [h1, h2], [2000])["reason"]
    assert swap(client, [k1], [h1])["status"] == "OK"


# ---- melts ----


def test_a_melt_answers_with_verify_and_a_retry_with_the_same(client: TestClient, node: FakeNode, mint_note):
    """A melt's verify is LUD-25's, always on (conftest pins VERIFY_ENABLED
    off), unguessable, and the same on a retry."""
    k1 = mint_note(5000)
    pr = fake_invoice(5000)
    first = melt(client, k1, pr)
    assert first["status"] == "OK" and first["pr"] == pr
    payment_hash = __import__("bolt11").decode(pr).payment_hash
    assert payment_hash not in first["verify"]
    # settled: the same melt to a retry, and its note burned
    assert melt(client, k1, pr) == first
    assert client.get(f"/w?k1={k1}").json()["maxWithdrawable"] == 0
    # into another invoice: already in use
    assert melt(client, k1, fake_invoice(5000)) == {"status": "ERROR", "reason": "already in use"}
    node.payment_actually_completed = True
    verify = client.get(verify_path(first["verify"])).json()
    assert verify["settled"] is True and len(verify["preimage"]) == 64


def test_a_failed_melt_restores_and_may_melt_into_the_same_pr_again(client: TestClient, node: FakeNode, mint_note):
    k1 = mint_note(5000)
    pr = fake_invoice(5000)
    node.fail_payments = True
    node.payment_actually_completed = False
    failed = melt(client, k1, pr)
    assert failed["status"] == "OK"
    # restored: its verify names nothing, the note is outstanding again
    assert client.get(verify_path(failed["verify"])).json()["status"] == "ERROR"
    assert client.get(f"/w?k1={k1}").json()["maxWithdrawable"] == 5000
    # the same note into the same pr is a new melt, with a new verify
    node.fail_payments = False
    again = melt(client, k1, pr)
    assert again["status"] == "OK" and again["verify"] != failed["verify"]
    assert node.paid == [pr]


def test_an_invoice_another_melt_paid_is_refused(client: TestClient, node: FakeNode, mint_note):
    a, b = mint_note(5000), mint_note(5000)
    pr = fake_invoice(5000)
    assert melt(client, a, pr)["status"] == "OK"
    assert "already used" in melt(client, b, pr)["reason"]
    assert client.get(f"/w?k1={b}").json()["maxWithdrawable"] == 5000


def test_a_mint_invoice_cannot_be_melted_into(client: TestClient, node: FakeNode, mint_note):
    k1 = mint_note(5000)
    _, h = fresh_secret()
    pr = client.get(f"/p/cb?amount=5000&comment={h}").json()["pr"]
    assert "issued itself" in melt(client, k1, pr)["reason"]
    assert notes.note_amount(k1_id(k1)) == 5000


@pytest.mark.parametrize("kind", ["k1", "p"])
def test_a_pending_note_is_worth_zero(client: TestClient, node: FakeNode, mint_note, monkeypatch, kind):
    from tests.conftest import melt_in_background

    k1 = mint_note(5000)
    node.pay_delay = 3
    thread = melt_in_background(client, k1, fake_invoice(5000), monkeypatch)
    query = f"k1={k1}" if kind == "k1" else f"p={sha256(bytes.fromhex(k1)).hexdigest()}"
    data = client.get(f"/w?{query}").json()
    assert data["maxWithdrawable"] == 0 and "c" not in data["lnurlcash"]
    assert swap(client, [k1], [fresh_secret()[1]]) == {"status": "ERROR", "reason": "pending"}
    thread.join()
