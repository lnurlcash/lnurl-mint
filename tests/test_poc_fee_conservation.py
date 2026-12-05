"""Value conservation under LUD-25's fees as of luds 67fbf61/b071263.

LUD-25 charges fees only when value enters this mint: a mint of `amount`
credits amount - base_msat - floor(amount * ppm / 1e6), in whole msat; a
swap (rotate, split, merge) is free and keeps the value exactly; a melt
burns the whole note and pays its `pr`, anything from the value rounded down
to whole sats up to the value, the mint keeping what the `pr` leaves.

(This file replaces the 2026-08-17 PoC B4, which hunted inflation through
the old split base fee and merge refund - both gone with free swaps, and
with them the operator fee-raise over-refund it documented.)

A white-box Ledger drives the real endpoints (TestClient + FakeNode) and
tracks paid_in (gross invoice amounts), melted_out (what melt invoices
were for), fees (mint fees withheld) and kept (melt remainders). After
every operation it asserts the conservation identity

    paid_in == outstanding + melted_out + fees + kept

reading every note's value straight from the db (never trusting a
response). Any cycle ending with attacker_gain = outstanding + melted_out
- paid_in > 0 is an inflation bug.
"""

from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from lnurl_mint import bech32m
from lnurl_mint.config import settings
from lnurl_mint.db import notes
from tests.conftest import FakeNode, bearer_id, fake_invoice, fresh_secret, k1_id, melt, swap


class Ledger:
    def __init__(self, client: TestClient, node: FakeNode) -> None:
        self.client = client
        self.node = node
        self.paid_in = 0
        self.melted_out = 0
        self.fees = 0  # mint fees withheld
        self.kept = 0  # what melt invoices left of their notes' value
        self.ids: list[str] = []  # outstanding note ids, white-box

    # -- operations (each asserts its own expected arithmetic) --

    def mint(self, gross_msat: int) -> str:
        k1, comment = fresh_secret()
        resp = self.client.get(f"/p/cb?amount={gross_msat}&comment={comment}").json()
        assert resp.get("pr"), resp
        self.node.settled.add(sha256(self.node.last_preimage).hexdigest())
        net = self.client.get(f"/w?k1={k1}").json()["maxWithdrawable"]
        # exactly the quoted credit, the exact fee formula
        assert net == resp["lnurlcash"]["credit"] == settings.mint_credit_msat(gross_msat)
        self.paid_in += gross_msat
        self.fees += gross_msat - net
        self.ids.append(k1_id(k1))
        self.assert_conserved()
        return k1

    def swap(self, k1s: list[str], amounts: list[int], outputs: int | None = None) -> list[str]:
        """A swap into `outputs` notes (len(amounts) + 1 by default): each
        but the last worth its amount, the last the rest."""
        values = [notes.note_amount(k1_id(k1)) for k1 in k1s]
        assert None not in values
        secrets = [fresh_secret() for _ in range(outputs or len(amounts) + 1)]
        r = swap(self.client, k1s, [h for _, h in secrets], amounts)
        assert r["status"] == "OK", r
        for k1 in k1s:
            self.ids.remove(k1_id(k1))
        self.ids.extend(bearer_id(h) for _, h in secrets)
        expected = amounts + [sum(values) - sum(amounts)]  # type: ignore[arg-type]
        assert [notes.note_amount(bearer_id(h)) for _, h in secrets] == expected
        self.assert_conserved()
        return [k1 for k1, _ in secrets]

    def melt(self, k1: str, invoice_msat: int | None = None) -> None:
        value = notes.note_amount(k1_id(k1))
        assert value is not None
        paid = value if invoice_msat is None else invoice_msat
        r = melt(self.client, k1, fake_invoice(paid))
        assert r["status"] == "OK", r
        self.melted_out += paid
        self.kept += value - paid
        self.ids.remove(k1_id(k1))
        self.assert_conserved()

    # -- accounting --

    def outstanding(self) -> int:
        return sum(notes.note_amount(i) or 0 for i in self.ids)

    def attacker_gain(self) -> int:
        return self.outstanding() + self.melted_out - self.paid_in

    def assert_conserved(self) -> None:
        assert self.paid_in == self.outstanding() + self.melted_out + self.fees + self.kept


@pytest.fixture
def ledger(client: TestClient, node: FakeNode) -> Ledger:
    return Ledger(client, node)


@pytest.fixture
def fee_settings(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "base_fee_msat", 1000)
    monkeypatch.setattr(settings, "fee_ppm", 2000)
    monkeypatch.setattr(settings, "min_mint_msat", 0)
    monkeypatch.setattr(settings, "min_sendable_msat", 1000)


def test_simple_cycles(ledger: Ledger, fee_settings):
    # mint -> rotate -> melt: one mint fee, 1000 + 0.2% of 100_000
    k1 = ledger.mint(100_000)
    (k1,) = ledger.swap([k1], [])
    ledger.melt(k1)
    assert ledger.attacker_gain() == -1200

    # mint -> split -> merge -> melt: swaps are free
    k1 = ledger.mint(100_000)
    a, change = ledger.swap([k1], [40_000])
    (k1,) = ledger.swap([a, change], [])
    ledger.melt(k1)
    assert ledger.attacker_gain() == -2400

    # a deep split into 1 msat dust, all merged back, melted
    k1 = ledger.mint(1_000_000)
    parts = ledger.swap([k1], [1] * 9)
    (k1,) = ledger.swap(parts, [])
    ledger.melt(k1)
    assert ledger.attacker_gain() == -2400 - 3000


def test_a_hundred_note_merge_mints_nothing(ledger: Ledger, fee_settings, monkeypatch):
    """Without a split fee there is no merge refund to print money with: a
    hundred dust notes merge into exactly their sum."""
    monkeypatch.setattr(settings, "max_k1s", 100)
    k1 = ledger.mint(301_000)
    parts = ledger.swap([k1], [1000] * 99)
    (k1,) = ledger.swap(parts, [])
    assert notes.note_amount(k1_id(k1)) == settings.mint_credit_msat(301_000)
    ledger.melt(k1)
    assert ledger.attacker_gain() == -(1000 + 602)


def test_a_melt_below_the_value_keeps_the_remainder(ledger: Ledger, fee_settings):
    k1 = ledger.mint(100_000)  # 98_800
    ledger.melt(k1, 98_000)
    assert ledger.kept == 800
    assert ledger.attacker_gain() == -2000


def test_the_credit_never_favors_the_payer(ledger: Ledger, monkeypatch):
    """Property sweep: the quoted credit is the formula, in whole msat, and
    never more than amount - base_msat."""
    for base_fee in (0, 1, 500, 1000, 1500, 10_000):
        for ppm in (0, 1, 1000, 100_000):
            monkeypatch.setattr(settings, "base_fee_msat", base_fee)
            monkeypatch.setattr(settings, "fee_ppm", ppm)
            for gross in (1000, 10_000, 999_999, 1_000_000, 1_500_000, 100_000_000):
                credit = settings.mint_credit_msat(gross)
                assert credit == gross - base_fee - gross * ppm // 1_000_000
                assert credit <= gross - base_fee


def test_failed_requests_change_no_value(ledger: Ledger, fee_settings):
    """Every adversarially-malformed swap fails atomically: no input burned,
    no output minted, ledger untouched."""
    k1 = ledger.mint(100_000)
    value = notes.note_amount(k1_id(k1))
    _, h = fresh_secret()
    # the same note spent twice
    assert swap(ledger.client, [k1, k1], [h])["status"] == "ERROR"
    # two p naming one note
    assert swap(ledger.client, [k1], [h, h], [1000])["status"] == "ERROR"
    # a p naming an outstanding note
    existing = bech32m.encode_cp1(bytes.fromhex(k1_id(k1)))
    assert swap(ledger.client, [k1], [existing])["reason"] == "already in use"
    # more than the value
    _, h2 = fresh_secret()
    assert swap(ledger.client, [k1], [h, h2], [value])["reason"] == "insufficient value"
    assert notes.note_amount(k1_id(k1)) == value
    assert notes.note_amount(bearer_id(h)) is None and notes.note_amount(bearer_id(h2)) is None
    ledger.assert_conserved()


def test_a_merge_can_exceed_max_sendable_but_stays_conserved(ledger: Ledger, fee_settings, monkeypatch):
    """maxSendable bounds /p/cb only; nothing caps a merged note's value.
    Not inflation, documented here because it doubles the melt size an
    operator may expect to have to route."""
    monkeypatch.setattr(settings, "max_sendable_msat", 200_000)
    k1a = ledger.mint(200_000)
    k1b = ledger.mint(200_000)
    (k1,) = ledger.swap([k1a, k1b], [])
    assert notes.note_amount(k1_id(k1)) > settings.max_sendable_msat
    ledger.melt(k1)
    assert ledger.attacker_gain() == -2 * 1400
