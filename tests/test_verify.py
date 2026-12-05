import asyncio
import sqlite3
import threading
from hashlib import sha256

import bolt11
from fastapi.testclient import TestClient

import lnurl_mint.router as router_module
from lnurl_mint.config import settings
from lnurl_mint.db import NoteStore, notes
from tests.conftest import fake_invoice, fresh_secret, k1_id, melt_in_background, verify_path


def _mint(client: TestClient) -> dict:
    _, comment = fresh_secret()
    return client.get(f"/p/cb?amount=5000&comment={comment}").json()


def test_verify_url_absent_by_default(client: TestClient):
    assert "verify" not in _mint(client)


def test_verify_url_is_an_unguessable_token(client: TestClient, node, monkeypatch):
    """LUD-25: every verify URL is unguessable - never derived from the
    invoice's payment hash, which the payer's wallet (and anyone it shows
    the invoice to) knows."""
    monkeypatch.setattr(settings, "verify_enabled", True)
    data = _mint(client)
    payment_hash = sha256(node.last_preimage).hexdigest()
    assert data["verify"].startswith("http://testserver/verify/")
    assert payment_hash not in data["verify"]
    assert client.get(f"/verify/{payment_hash}").json() == {"status": "ERROR", "reason": "Not found"}


def test_verify_reports_unsettled_before_payment(client: TestClient, node, monkeypatch):
    monkeypatch.setattr(settings, "verify_enabled", True)
    data = _mint(client)
    result = client.get(verify_path(data["verify"])).json()
    assert result == {"status": "OK", "settled": False, "pr": data["pr"]}
    # the preimage is only handed over once settled
    assert node.last_preimage.hex() not in client.get(verify_path(data["verify"])).text


def test_verify_reports_settled_after_payment(client: TestClient, node, monkeypatch):
    monkeypatch.setattr(settings, "verify_enabled", True)
    data = _mint(client)
    node.settled.add(sha256(node.last_preimage).hexdigest())
    result = client.get(verify_path(data["verify"])).json()
    assert result == {"status": "OK", "settled": True, "pr": data["pr"], "preimage": node.last_preimage.hex()}


def test_verify_unknown_token_is_not_found(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "verify_enabled", True)
    assert client.get(f"/verify/{'00' * 16}").json() == {"status": "ERROR", "reason": "Not found"}


def test_verify_stays_settled_after_the_note_is_spent(client: TestClient, node, monkeypatch):
    # LUD-21 verify answers "was this invoice ever paid", not "is there a
    # spendable note right now" - those diverge once the note is rotated
    monkeypatch.setattr(settings, "verify_enabled", True)
    secret, comment = fresh_secret()
    data = client.get(f"/p/cb?amount=5000&comment={comment}").json()
    preimage = node.last_preimage.hex()
    node.settled.add(sha256(node.last_preimage).hexdigest())
    assert client.get(verify_path(data["verify"])).json()["preimage"] == preimage
    _, h = fresh_secret()
    assert client.post("/w/cb", data={"k1": secret, "p": h}).json()["status"] == "OK"
    result = client.get(verify_path(data["verify"])).json()
    assert result["settled"] is True and result["preimage"] == preimage


def test_a_mint_verify_is_disabled_entirely_when_verify_enabled_is_false(client: TestClient, node, monkeypatch):
    # VERIFY_ENABLED=false is a real off switch for mint invoices, not just
    # a hidden URL: a token handed out while on answers Not found once off
    monkeypatch.setattr(settings, "verify_enabled", True)
    data = _mint(client)
    monkeypatch.setattr(settings, "verify_enabled", False)
    node.settled.add(sha256(node.last_preimage).hexdigest())
    assert client.get(verify_path(data["verify"])).json() == {"status": "ERROR", "reason": "Not found"}


def test_a_melt_always_carries_pr_and_verify(client: TestClient, node, mint_note):
    """A melt's verify is LUD-25's own MUST, independent of VERIFY_ENABLED
    (off in the test env, see conftest)."""
    assert settings.verify_enabled is False
    k1 = mint_note(5000)
    pr = fake_invoice(5000)
    data = client.get("/w/cb", params={"k1": k1, "pr": pr}).json()
    assert data["pr"] == pr
    assert data["verify"].startswith("http://testserver/verify/")
    assert bolt11.decode(pr).payment_hash not in data["verify"]


def test_melt_verify_reports_settled_and_a_matching_preimage_once_paid(client: TestClient, node, mint_note):
    # the preimage handed back here is proof of the *outgoing* payment's own
    # settlement, not a bearer secret - the note that funded the melt is
    # already burned by the time anyone could use it
    k1 = mint_note(5000)
    pr = fake_invoice(5000)
    node.payment_actually_completed = True  # the node's own view: this payment settled
    data = client.get("/w/cb", params={"k1": k1, "pr": pr}).json()
    result = client.get(verify_path(data["verify"])).json()
    assert result["status"] == "OK" and result["settled"] is True and result["pr"] == pr
    assert result["preimage"] == node.melt_preimages[bolt11.decode(pr).payment_hash].hex()


def test_melt_verify_reports_unsettled_while_genuinely_pending(client: TestClient, node, mint_note, monkeypatch):
    """Real in-flight state: the melt has been accepted and its note marked
    pending, but pay_invoice hasn't returned yet - see
    conftest.melt_in_background."""
    k1 = mint_note(5000)
    pr = fake_invoice(5000)
    payment_gate = threading.Event()
    real_pay_invoice = router_module.pay_invoice

    async def gated_pay_invoice(invoice, config, fee_limit_msat, amount_msat=None):
        for _ in range(600):
            if payment_gate.is_set():
                break
            await asyncio.sleep(0.05)
        return await real_pay_invoice(invoice, config, fee_limit_msat)

    monkeypatch.setattr(router_module, "pay_invoice", gated_pay_invoice)
    tokens: list[str] = []
    real_record_melt = notes.record_melt

    def _record(payment_hash, invoice, note_id):
        tokens.append(real_record_melt(payment_hash, invoice, note_id))
        return tokens[-1]

    monkeypatch.setattr(notes, "record_melt", _record)
    thread = melt_in_background(client, k1, pr, monkeypatch)
    result = client.get(f"/verify/{tokens[0]}").json()
    assert result == {"status": "OK", "settled": False, "pr": pr}
    payment_gate.set()
    thread.join()
    assert thread.result["melt"]["status"] == "OK"  # type: ignore[attr-defined]


def test_melt_verify_reports_settled_immediately_once_finalized_even_if_the_node_lags(
    client: TestClient, node, mint_note
):
    """Once _melt_pay finalizes a melt, verify reports settled via
    NoteStore.mark_melt_settled - not by re-asking a funding source that
    may still lag."""
    k1 = mint_note(5000)
    data = client.get("/w/cb", params={"k1": k1, "pr": fake_invoice(5000)}).json()
    assert notes.note_spent(k1_id(k1)) is True
    assert node.payment_actually_completed is False  # the node's own live view lags
    assert client.get(verify_path(data["verify"])).json()["settled"] is True


def test_a_restored_melts_verify_is_not_found(client: TestClient, node, mint_note):
    """LUD-25: once the payment failed and the note is restored, the melt's
    verify answers an error; a WALLET looks the note up."""
    k1 = mint_note(5000)
    node.fail_payments = True
    data = client.get("/w/cb", params={"k1": k1, "pr": fake_invoice(5000)}).json()
    assert client.get(verify_path(data["verify"])).json() == {"status": "ERROR", "reason": "Not found"}
    assert client.get(f"/w?k1={k1}").json()["maxWithdrawable"] == 5000


def test_mints_table_migrates_from_before_lud21(tmp_path):
    # a database from before this feature has a `mints` table with no `pr`
    # column - this mint has no migration framework, and telling an
    # operator to just delete their database isn't acceptable when it
    # holds real outstanding notes, so the column must be added by hand
    db_path = str(tmp_path / "pre-lud21.db")
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE mints (payment_hash TEXT PRIMARY KEY, amount_msat INTEGER NOT NULL,"
        " minted INTEGER NOT NULL DEFAULT 0)"
    )
    conn.execute("INSERT INTO mints (payment_hash, amount_msat) VALUES ('deadbeef', 5000)")
    conn.commit()
    conn.close()

    store = NoteStore(db_path)
    assert store.pending_mint("deadbeef") == 5000
    assert store.mint_pr("deadbeef") == ""
    store.create_mint("newhash", "lnbcrt1...", 3000, "note-new")
    assert store.mint_pr("newhash") == "lnbcrt1..."


def test_melts_table_migrates_from_before_mark_melt_settled(tmp_path):
    # a database from before mark_melt_settled has a `melts` table with no
    # `settled` column - existing rows predate it entirely, and must default
    # to 0 (router._melt_settled then falls back to a live check for them,
    # same as it always did)
    db_path = str(tmp_path / "pre-settled.db")
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE melts (payment_hash TEXT PRIMARY KEY, pr TEXT NOT NULL)")
    conn.execute("INSERT INTO melts (payment_hash, pr) VALUES ('deadbeef', 'lnbcrt1...')")
    conn.commit()
    conn.close()

    store = NoteStore(db_path)
    assert store.melt_pr("deadbeef") == "lnbcrt1..."
    assert store.melt_settled("deadbeef") is False
    store.mark_melt_settled("deadbeef")
    assert store.melt_settled("deadbeef") is True


def test_note_columns_are_renamed(tmp_path):
    # a database from before these columns were renamed kept a mint's note
    # in `comment_hash` and a burn's outputs in `h`/`h2` -
    # the same hex(Q) values, carried over by a plain column rename
    db_path = str(tmp_path / "pre-cp1.db")
    q, q2, q3 = "aa" * 32, "bb" * 32, "cc" * 32
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE notes (id TEXT PRIMARY KEY, amount_msat INTEGER NOT NULL,"
        " spent INTEGER NOT NULL DEFAULT 0, pending INTEGER NOT NULL DEFAULT 0, pending_payment_hash TEXT)"
    )
    conn.execute(
        "CREATE TABLE mints (payment_hash TEXT PRIMARY KEY, pr TEXT NOT NULL, amount_msat INTEGER NOT NULL,"
        " minted INTEGER NOT NULL DEFAULT 0, comment_hash TEXT)"
    )
    conn.execute(
        "CREATE TABLE burns (burn_key TEXT PRIMARY KEY, h TEXT NOT NULL, h2 TEXT,"
        " amount1_msat INTEGER NOT NULL, amount2_msat INTEGER)"
    )
    conn.execute("INSERT INTO notes (id, amount_msat) VALUES (?, 2000)", (q,))
    conn.execute(
        "INSERT INTO mints (payment_hash, pr, amount_msat, comment_hash) VALUES ('ph', 'lnbcrt1...', 3000, ?)", (q2,)
    )
    conn.execute("INSERT INTO burns (burn_key, h, h2, amount1_msat, amount2_msat) VALUES ('old', ?, ?, 1, 2)", (q3, q))
    conn.commit()
    conn.close()

    store = NoteStore(db_path)
    columns = {t: {r[1] for r in store.conn.execute(f"PRAGMA table_info({t})")} for t in ("notes", "mints", "burns")}
    assert "id" in columns["notes"] and "cp1" not in columns["notes"]
    assert "note_id" in columns["mints"] and "comment_hash" not in columns["mints"]
    assert {"id", "id2"} <= columns["burns"] and not {"h", "h2"} & columns["burns"]
    assert store.note_amount(q) == 2000
    assert store.pending_mint_by_note_id(q2) == ("ph", 3000)
    burn = store.find_burn(["old"])
    assert burn is not None and burn.outputs == [(q3, 1), (q, 2)]
    # and opening it again is a no-op
    assert NoteStore(db_path).note_amount(q) == 2000


def test_outstanding_msat_is_zero_for_a_fresh_store(tmp_path):
    store = NoteStore(str(tmp_path / "notes.db"))
    assert store.outstanding_msat() == 0


def test_outstanding_msat_sums_every_materialized_note(tmp_path):
    store = NoteStore(str(tmp_path / "notes.db"))
    store.create_mint("hash-a", "lnbcrt1...", 2000, "note-a")
    store.settle_mint("hash-a")
    store.create_mint("hash-b", "lnbcrt1...", 3000, "note-b")
    store.settle_mint("hash-b")
    assert store.outstanding_msat() == 5000


def test_outstanding_msat_ignores_a_settled_mint_never_materialized(tmp_path):
    # only counts notes actually looked up at least once (settle_mint is
    # what materializes the `mints` row into a `notes` row - see
    # NoteStore.outstanding_msat's own docstring for why)
    store = NoteStore(str(tmp_path / "notes.db"))
    store.create_mint("hash-a", "lnbcrt1...", 2000, "note-a")
    assert store.outstanding_msat() == 0


def test_outstanding_msat_includes_a_pending_note(tmp_path):
    # a note reserved by an in-flight melt (mark_pending) is still
    # outstanding until its melt actually settles - per LUD-25, SERVICE
    # MUST NOT burn it until then
    store = NoteStore(str(tmp_path / "notes.db"))
    store.create_mint("hash-a", "lnbcrt1...", 2000, "note-a")
    store.settle_mint("hash-a")
    store.mark_pending(["note-a"], "melt-payment-hash")
    assert store.outstanding_msat() == 2000


def test_outstanding_msat_survives_a_swap(tmp_path):
    # a rotate/split/merge (NoteStore.swap) burns one set of notes and
    # mints another - the total should reflect the new note(s), not the
    # burned one(s), and stay the same when their combined value doesn't
    # change (a plain rotate)
    store = NoteStore(str(tmp_path / "notes.db"))
    store.create_mint("hash-a", "lnbcrt1...", 2000, "note-a")
    store.settle_mint("hash-a")
    store.swap(["note-a"], [("new-hash", 2000)])
    assert store.outstanding_msat() == 2000


def test_outstanding_msat_drops_after_finalize_melt(tmp_path):
    # unlike a swap, a melt (finalize_melt) burns a note with no
    # replacement - the total must actually go down
    store = NoteStore(str(tmp_path / "notes.db"))
    store.create_mint("hash-a", "lnbcrt1...", 2000, "note-a")
    store.settle_mint("hash-a")
    store.create_mint("hash-b", "lnbcrt1...", 3000, "note-b")
    store.settle_mint("hash-b")
    store.finalize_melt(["note-a"])
    assert store.outstanding_msat() == 3000
