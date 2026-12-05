import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Callable, Literal

from .config import settings
from .errors import log_internal_error


class PendingNoteError(Exception):
    """Raised when a callback tries to burn a note that's mid-melt (see
    NoteStore.mark_pending) - a distinct case from "invalid or already
    spent" per the spec, which requires SERVICE reject it with
    {"status": "ERROR", "reason": "pending"} rather than a generic error."""


class OutputCollisionError(ValueError):
    """Raised when a replacement note id is already registered."""

    def __init__(self, note_id: str) -> None:
        super().__init__("already in use")
        self.note_id = note_id


class InvoiceUsedError(ValueError):
    """Raised when a melt names an invoice another melt is paying, or paid:
    payments are keyed by payment hash, so that melt's payment would settle
    this one without any funds moving. Once it failed and restored its
    notes, the invoice may be melted into again (LUD-25)."""

    def __init__(self) -> None:
        super().__init__("Invoice already used by an earlier melt - use a fresh one.")


# how long a mint invoice stays open, which is how long the Q it names stays
# pending (LUD-25's note states): a WALLET pays at once or not at all, and an
# open invoice holds its Q at no cost to whoever asked for it, so LUD-25 asks
# for short-lived ones. The node's invoice expires with it.
MINT_INVOICE_EXPIRY_SECONDS = 60 * 60

NoteStateKind = Literal["unknown", "outstanding", "pending", "burned"]


@dataclass(frozen=True)
class NoteState:
    """Where a Q stands (LUD-25's note states). `amount_msat` is its value
    while outstanding (0 otherwise); `locked_at` when this mint credited it,
    where a relative timelock starts - 0 for a Q it never credited, whose
    relative lock is not checked.

    unknown: never credited and never named by a mint invoice.
    pending: in a melt whose payment is in flight, or named by an open mint
    invoice. burned: spent, or named by a mint invoice that expired unpaid."""

    kind: NoteStateKind
    amount_msat: int = 0
    locked_at: int = 0


@dataclass(frozen=True)
class OpenMint:
    """An unpaid, unexpired mint invoice naming a note: what a retry of its
    request is answered with."""

    payment_hash: str
    pr: str
    credit_msat: int  # what the note will be worth: the invoice's quoted credit
    requested_msat: int | None  # what the invoice was asked for


@dataclass(frozen=True)
class Burn:
    """What an earlier swap or internal transfer of exactly one set of notes
    minted: every output and its value, in the order of the request, and
    the username an internal transfer credited (None for a swap)."""

    outputs: list[tuple[str, int]]
    to_username: str | None


VerifyKind = Literal["mint", "melt", "address_fee"]


class NoteStore:
    """The set of outstanding bearer notes this mint has issued, plus the
    pending mints (invoices that become a note once paid).

    No spendable secret is ever persisted: per LUD-25 a note is its taproot
    output key Q, and is stored under hex(Q) - the `cp1` a WALLET disclosed
    on the payRequest `comment` (see create_mint/settle_mint) or as `p1`/`p2`
    on a rotate/split/merge. A leaked database reveals how many notes are
    outstanding and for how much, but lets nobody spend them: this mint never
    has a spend to begin with, on top of never persisting one.

    Burned notes are kept with spent=1 rather than deleted, so a
    replayed k1 fails as "already spent" instead of dangling.

    Every operation that burns and/or mints runs in a single transaction:
    per the spec, if any k1 in a multi-k1 request is invalid the whole
    request fails and no note may be burned or minted.

    Also holds `usernames` (upsert_username/username_branch/
    claim_next_index): LUD-25's cx1 registration, letting a WALLET
    claim a Lightning Address that auto-mints `cp1` notes off its own
    branch. This is the one piece of durable per-caller state this mint
    keeps beyond bearer notes themselves - a public key binding, never a
    balance or an account."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(self.path, check_same_thread=False)
            # wait up to 5s on a locked database instead of raising
            # "database is locked" at once (sqlite's default). Only matters
            # if a second process ever opens this same file (an operator
            # inspecting it with the sqlite CLI, or someone ignoring the
            # single-process rule in the README) - within this process all
            # access is serialized above anyway.
            self._conn.execute("PRAGMA busy_timeout = 5000")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS notes ("
                " id TEXT PRIMARY KEY,"  # hex(Q), the note's taproot output key - never a spend
                " amount_msat INTEGER NOT NULL,"
                " spent INTEGER NOT NULL DEFAULT 0,"
                " pending INTEGER NOT NULL DEFAULT 0,"  # reserved by an in-flight melt, see mark_pending
                " pending_payment_hash TEXT)"  # that melt's invoice hash, for reconcile_pending_melts
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS mints ("
                " payment_hash TEXT PRIMARY KEY,"
                " pr TEXT NOT NULL,"  # LUD-21 verify only, never the secret
                " amount_msat INTEGER NOT NULL,"
                " minted INTEGER NOT NULL DEFAULT 0,"
                " note_id TEXT)"  # the note this mint credits, as hex(Q), see create_mint
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS melts ("
                " payment_hash TEXT PRIMARY KEY,"
                " pr TEXT NOT NULL,"  # the melted-into invoice, for LUD-25 melt verify
                " settled INTEGER NOT NULL DEFAULT 0)"  # see mark_melt_settled
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS burns ("
                " burn_key TEXT PRIMARY KEY,"  # sorted, '|'-joined note ids burned together, see _burn_key
                " id TEXT NOT NULL,"  # the note minted (p1), as hex(Q)
                " id2 TEXT,"  # the change note (p2), as hex(Q); NULL unless this burn was a split
                " amount1_msat INTEGER NOT NULL,"  # value minted under id
                " amount2_msat INTEGER)"  # value minted under id2; NULL unless a split
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS usernames ("
                " username TEXT PRIMARY KEY,"
                " cx1 TEXT NOT NULL,"  # hex(P || chain_code), LUD-25's watch-only branch export
                " next_index INTEGER NOT NULL DEFAULT 0)"  # see claim_next_index
            )
            # databases from before these columns were renamed: a mint's note
            # was `comment_hash`, and a burn's outputs `h`/`h2` - the same
            # hex(Q) values, only renamed
            self._rename_column_if_present(self._conn, "mints", "comment_hash", "note_id")
            self._rename_column_if_present(self._conn, "burns", "h", "id")
            self._rename_column_if_present(self._conn, "burns", "h2", "id2")
            # add-a-column migrations for databases created before that
            # column existed - this mint has no other migration mechanism,
            # so the alternative would be telling an operator to delete
            # their database (real outstanding notes, not just disposable
            # dev state). See _add_column_if_missing.
            #
            # a database from before LUD-21 verify has no `pr` on `mints` -
            # existing rows predate it entirely, so they get an empty one;
            # they're pending mint invoices, not notes, and short-lived
            self._add_column_if_missing(self._conn, "mints", "pr", "TEXT NOT NULL DEFAULT ''")
            # a database from before the async-melt pending lock has no
            # `pending` on `notes` - existing rows predate it entirely, so
            # nothing was ever mid-melt and 0 is the correct default
            self._add_column_if_missing(self._conn, "notes", "pending", "INTEGER NOT NULL DEFAULT 0")
            # a database from before reconcile_pending_melts has no way to
            # look a stranded pending note's invoice back up - existing
            # pending rows (if any) predate this column and are simply
            # invisible to pending_melts until the next mark_pending call
            # touches them, same as any other pre-migration NULL
            self._add_column_if_missing(self._conn, "notes", "pending_payment_hash", "TEXT")
            # a database from before LUD-25 comment protection has no
            # `note_id` (nor `comment_hash`) on `mints` - existing rows predate
            # it entirely, so they get NULL and never settle into a note
            self._add_column_if_missing(self._conn, "mints", "note_id", "TEXT")
            # when this mint credited a note - where a spend's relative
            # timelock (BIP-68, via lnurlcashkernel) starts counting. Rows
            # from before it get 0: credited "long ago", the right answer
            # for any relative lock on a note that old.
            self._add_column_if_missing(self._conn, "notes", "locked_at", "INTEGER NOT NULL DEFAULT 0")
            # a database from before mark_melt_settled has no `settled` on
            # `melts` - existing rows predate it entirely; router._melt_settled
            # falls back to a live is_payment_complete check whenever this is
            # 0, so a pre-migration row (correctly defaulted to 0) just costs
            # one such check the first time it's polled, same as before
            self._add_column_if_missing(self._conn, "melts", "settled", "INTEGER NOT NULL DEFAULT 0")
            # NIP-57 zaps (see nostr.py): the kind 9734 request an invoice
            # was bound to, verbatim, and the id of the kind 9735 receipt
            # once one was published; both NULL for an ordinary mint.
            # `created_at` bounds how long an unpaid zap invoice is polled
            # for settlement - rows from before it get 0 and are never
            # polled, which is right: they predate zaps entirely
            self._add_column_if_missing(self._conn, "mints", "zap_request", "TEXT")
            self._add_column_if_missing(self._conn, "mints", "zap_receipt", "TEXT")
            self._add_column_if_missing(self._conn, "mints", "created_at", "INTEGER NOT NULL DEFAULT 0")
            # NIP-05 (see upsert_username/nostr_pubkey): an optional npub
            # a WALLET supplied alongside cx1, hex-decoded. NULL for a
            # username registered before this existed, or that never
            # supplied one - both mean "not a NIP-05 name", same as any
            # other unregistered name (see router.get_nip05)
            self._add_column_if_missing(self._conn, "usernames", "nostr_pubkey", "TEXT")
            # LUD-26: a registered Lightning Address's mint names no note
            # until it settles - the share's next unused one is picked then
            # (see settle_mint), so an unpaid invoice leaves no unused index
            # behind. NULL for every other mint.
            self._add_column_if_missing(self._conn, "mints", "username", "TEXT")
            # the username an internal transfer credited (transfer_to_username),
            # which picked the burn's output itself, so its retry is
            # recognised; NULL for every rotate/split/merge
            self._add_column_if_missing(self._conn, "burns", "to_username", "TEXT")
            # every share key this mint ever accepted (LUD-26): none is
            # registered twice, so a captured proof never applies again. A
            # cx1 on file is hex(x(P) || chain_code) from before LUD-26 (64
            # bytes) or hex(chain_code || P) (65), so either is backfilled.
            self._conn.execute("CREATE TABLE IF NOT EXISTS accepted_keys (xp TEXT PRIMARY KEY)")
            self._conn.execute(
                "INSERT OR IGNORE INTO accepted_keys (xp)"
                " SELECT CASE WHEN length(cx1) = 128 THEN substr(cx1, 1, 64) ELSE substr(cx1, 67, 64) END"
                " FROM usernames"
            )
            # LUD-26's address fee: a registration held until its fee
            # invoice is paid (settle_address_fee), or released once it
            # expires unpaid. Only the payment hash and the invoice itself
            # are stored, never its preimage, same as `mints`.
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS address_fees ("
                " payment_hash TEXT PRIMARY KEY,"
                " pr TEXT NOT NULL,"
                " username TEXT NOT NULL,"
                " cx1 TEXT NOT NULL,"
                " nostr_pubkey TEXT,"
                " amount_msat INTEGER NOT NULL,"
                " created_at INTEGER NOT NULL,"
                " expires_at INTEGER NOT NULL,"
                " paid INTEGER NOT NULL DEFAULT 0)"
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS address_fees_username ON address_fees (username)")
            # LUD-21 verify URLs are unguessable tokens (LUD-25: never derived
            # from the invoice or its payment hash, which others may know),
            # one per mint invoice and one per melt; `note_id` is the note a
            # melt spends, so its retry finds the same token
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS verify_tokens ("
                " token TEXT PRIMARY KEY,"
                " payment_hash TEXT NOT NULL,"
                " kind TEXT NOT NULL,"  # mint, melt or address_fee, see VerifyKind
                " note_id TEXT)"
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS verify_tokens_note_id ON verify_tokens (note_id)")
            self._conn.execute("CREATE INDEX IF NOT EXISTS verify_tokens_payment_hash ON verify_tokens (payment_hash)")
            # a swap mints any number of notes (luds bea9255): every output,
            # as JSON [[id, amount_msat], ...], beside the first two in
            # id/id2. NULL for a burn from before, which had at most two.
            self._add_column_if_missing(self._conn, "burns", "outputs", "TEXT")
            # what a mint invoice was asked for, so its retry is recognised
            # (LUD-25); NULL for an invoice from before, never retried
            self._add_column_if_missing(self._conn, "mints", "requested_msat", "INTEGER")
            self._conn.commit()
        return self._conn

    @staticmethod
    def _add_column_if_missing(conn: sqlite3.Connection, table: str, column: str, ddl_suffix: str) -> None:
        """`ALTER TABLE table ADD COLUMN column ddl_suffix`, unless `column`
        is already there - table/column always come from literals in this
        file, never external input. The only migration mechanism this mint
        has; see the callers above for why each one exists."""
        columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl_suffix}")

    @staticmethod
    def _rename_column_if_present(conn: sqlite3.Connection, table: str, old: str, new: str) -> None:
        """`ALTER TABLE table RENAME COLUMN old TO new`, if `old` is still
        there - table/column always come from literals in this file."""
        columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if old in columns and new not in columns:
            conn.execute(f"ALTER TABLE {table} RENAME COLUMN {old} TO {new}")

    def create_mint(
        self,
        payment_hash: str,
        pr: str,
        amount_msat: int,
        note_id: str | None,
        zap_request: str | None = None,
        username: str | None = None,
        requested_msat: int | None = None,
    ) -> None:
        """Record an invoice for `requested_msat` that becomes a note worth
        `amount_msat` - its quoted credit - once it settles (see
        settle_mint). Only the payment hash and the invoice itself (`pr`,
        for LUD-21 verify) are stored.

        `note_id` is hex(Q) of the note to credit, from the `cp1` (or a
        bearer note's hex `h`) a WALLET sent as the LUD-12 `comment`, or
        derived by this mint for a registered Lightning Address. Raises
        ValueError, recording nothing, if it collides with an id already in
        use, either a note or another mint's - a WALLET generating a fresh
        note each time should never hit this honestly.

        `zap_request` is the NIP-57 kind 9734 the invoice was bound to,
        verbatim, for the receipt published once it settles (see
        unpublished_zaps).

        A registered Lightning Address's mint passes `username` and no
        `note_id`: its note is the share's next unused one, picked when the
        invoice settles (settle_mint), never now (LUD-26's Crediting)."""
        if (note_id is None) == (username is None):
            raise ValueError("a mint credits either a named note or a username's share")
        with self._lock, self.conn:
            if note_id is not None and self._id_in_use(note_id):
                raise ValueError("already in use")
            self.conn.execute(
                "INSERT INTO mints (payment_hash, pr, amount_msat, note_id, zap_request, created_at, username,"
                " requested_msat) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (payment_hash, pr, amount_msat, note_id, zap_request, int(time.time()), username, requested_msat),
            )

    def _id_in_use(self, note_id: str) -> bool:
        """Whether `note_id` already names a note, spent or not, or the note
        some mint invoice will credit once paid - either way, crediting a
        new note under it would collide. Caller holds the lock."""
        return (
            self.conn.execute(
                "SELECT 1 FROM notes WHERE id = ? UNION SELECT 1 FROM mints WHERE note_id = ?",
                (note_id, note_id),
            ).fetchone()
            is not None
        )

    def id_in_use(self, note_id: str) -> bool:
        with self._lock:
            return self._id_in_use(note_id)

    def pending_polled_mints(self, created_since: int, limit: int) -> list[str]:
        """Payment hashes of the `limit` newest unpaid invoices created at or
        after `created_since` (unix seconds) that only a settlement poll can
        settle: a zap's, whose client waits on the receipt, and a registered
        Lightning Address's, whose note no lookup can name until it settles
        (see settle_mint). Older ones are left alone."""
        rows = self.conn.execute(
            "SELECT payment_hash FROM mints WHERE minted = 0"
            " AND (zap_request IS NOT NULL OR username IS NOT NULL) AND created_at >= ?"
            " ORDER BY created_at DESC LIMIT ?",
            (created_since, limit),
        ).fetchall()
        return [row[0] for row in rows]

    def unpublished_zaps(self) -> list[tuple[str, str, str]]:
        """(payment_hash, pr, zap_request) of every settled zap invoice
        whose kind 9735 receipt has not reached a relay yet."""
        rows = self.conn.execute(
            "SELECT payment_hash, pr, zap_request FROM mints"
            " WHERE minted = 1 AND zap_request IS NOT NULL AND zap_receipt IS NULL"
        ).fetchall()
        return [(row[0], row[1], row[2]) for row in rows]

    def mark_zap_published(self, payment_hash: str, receipt_id: str) -> None:
        with self._lock, self.conn:
            self.conn.execute("UPDATE mints SET zap_receipt = ? WHERE payment_hash = ?", (receipt_id, payment_hash))

    def zap_receipt_id(self, payment_hash: str) -> str | None:
        row = self.conn.execute("SELECT zap_receipt FROM mints WHERE payment_hash = ?", (payment_hash,)).fetchone()
        return row[0] if row else None

    def pending_mint(self, payment_hash: str) -> int | None:
        """amount_msat of the not-yet-minted invoice `payment_hash`, if any."""
        row = self.conn.execute(
            "SELECT amount_msat FROM mints WHERE payment_hash = ? AND minted = 0", (payment_hash,)
        ).fetchone()
        return row[0] if row else None

    def pending_mint_by_note_id(self, note_id: str) -> tuple[str, int] | None:
        """(payment_hash, amount_msat) of the not-yet-minted invoice whose
        note is `note_id`, if any - the
        comment-keyed counterpart to pending_mint, used to lazily settle a
        note looked up by its WALLET-chosen secret rather than by the
        funding invoice's own payment hash (see router._mint_settled_by_note_id)."""
        row = self.conn.execute(
            "SELECT payment_hash, amount_msat FROM mints WHERE note_id = ? AND minted = 0", (note_id,)
        ).fetchone()
        return (row[0], row[1]) if row else None

    def open_mint(self, note_id: str, now: int | None = None) -> OpenMint | None:
        """The open mint invoice naming `note_id` - unpaid and unexpired -
        or None: what a retried mint request is answered with (LUD-25)."""
        now = int(time.time()) if now is None else now
        row = self.conn.execute(
            "SELECT payment_hash, pr, amount_msat, requested_msat FROM mints"
            " WHERE note_id = ? AND minted = 0 AND created_at + ? > ?",
            (note_id, MINT_INVOICE_EXPIRY_SECONDS, now),
        ).fetchone()
        return OpenMint(row[0], row[1], row[2], row[3]) if row else None

    def note_state(self, note_id: str, now: int | None = None) -> NoteState:
        """Where `note_id` stands (LUD-25's note states), a mint invoice's
        output included: pending while its invoice is open, burned once it
        expired unpaid. A paid one has its note on file. Callers settle a
        paid invoice first (router._note_amount_by_id asks the funding
        source), so an invoice reads as expired only once the node, too,
        says it is unpaid."""
        now = int(time.time()) if now is None else now
        row = self.conn.execute(
            "SELECT amount_msat, locked_at, spent, pending FROM notes WHERE id = ?", (note_id,)
        ).fetchone()
        if row is not None:
            amount_msat, locked_at, spent, pending = row
            if spent:
                return NoteState("burned", 0, locked_at)
            if pending:
                return NoteState("pending", 0, locked_at)
            return NoteState("outstanding", amount_msat, locked_at)
        open_row = self.conn.execute(
            "SELECT MAX(created_at + ? > ?) FROM mints WHERE note_id = ? AND minted = 0",
            (MINT_INVOICE_EXPIRY_SECONDS, now, note_id),
        ).fetchone()
        if open_row is None or open_row[0] is None:
            return NoteState("unknown")
        return NoteState("pending") if open_row[0] else NoteState("burned")

    def mint_uses_comment(self, payment_hash: str) -> bool:
        """Whether the mint invoice `payment_hash` used LUD-25 comment
        protection. Gates LUD-21 verify (router.verify_invoice): per spec,
        `SERVICE` MUST NOT offer verify for a mint's payment hash in the
        no-comment fallback, since there the payment preimage IS the note's
        entire bearer secret and verify would hand it to anyone holding the
        verify URL, not just the payer. Once a comment was used, the
        preimage redeems nothing, so verify is unconditionally safe there."""
        row = self.conn.execute(
            "SELECT note_id, username FROM mints WHERE payment_hash = ?", (payment_hash,)
        ).fetchone()
        # an address mint's preimage redeems nothing either: its note is a
        # key only the share's holder can spend
        return bool(row and (row[0] is not None or row[1] is not None))

    def mint_pr(self, payment_hash: str) -> str | None:
        """The invoice `payment_hash` was minted from (LUD-21 verify's `pr`
        field), or None if this mint never issued that payment_hash at all -
        regardless of whether it has since settled or been spent."""
        row = self.conn.execute("SELECT pr FROM mints WHERE payment_hash = ?", (payment_hash,)).fetchone()
        return row[0] if row else None

    def mint_settled(self, payment_hash: str) -> bool:
        """Whether the mint invoice `payment_hash` has ever settled - for
        LUD-21 verify, which must keep answering True even after the note
        it produced is later rotated/split/merged/melted away (see
        note_amount, which only answers "is there a spendable note *right
        now*", a different question)."""
        row = self.conn.execute("SELECT minted FROM mints WHERE payment_hash = ?", (payment_hash,)).fetchone()
        return bool(row and row[0])

    def settle_mint(self, payment_hash: str, derive: "DeriveNote | None" = None) -> int | None:
        """Turn a settled mint invoice into an outstanding note, under the
        note_id create_mint recorded (already checked not to collide), or
        for a registered Lightning Address's mint under the share's next
        unused note, picked now with `derive` (see _claim_index). Returns its
        value, or None if a concurrent request already minted it (in which
        case the note already exists and note_amount finds it), or if the
        mint names no note at all."""
        with self._lock, self.conn:
            cursor = self.conn.execute(
                "UPDATE mints SET minted = 1 WHERE payment_hash = ? AND minted = 0"
                " AND (note_id IS NOT NULL OR username IS NOT NULL)",
                (payment_hash,),
            )
            if cursor.rowcount != 1:
                return None
            amount_msat, note_id, username = self.conn.execute(
                "SELECT amount_msat, note_id, username FROM mints WHERE payment_hash = ?", (payment_hash,)
            ).fetchone()
            if note_id is None:
                if derive is None:
                    raise ValueError("settling an address mint needs the share's derivation")
                note_id, _ = self._claim_index(username, derive)
                self.conn.execute("UPDATE mints SET note_id = ? WHERE payment_hash = ?", (note_id, payment_hash))
            self.conn.execute(
                "INSERT INTO notes (id, amount_msat, locked_at) VALUES (?, ?, ?)",
                (note_id, amount_msat, int(time.time())),
            )
            return amount_msat

    def note_record(self, note_id: str) -> tuple[int, int, bool, bool] | None:
        """(amount_msat, locked_at, spent, pending) of the note `note_id`,
        spent or not - what verifying a spend of it needs (locked_at starts
        a relative timelock), even for a burn being retried. None if this
        mint never issued it."""
        row = self.conn.execute(
            "SELECT amount_msat, locked_at, spent, pending FROM notes WHERE id = ?", (note_id,)
        ).fetchone()
        return (row[0], row[1], bool(row[2]), bool(row[3])) if row else None

    def note_amount(self, note_id: str) -> int | None:
        """Value of the outstanding (unspent) note with id `note_id`
        (hex(Q)), or None."""
        row = self.conn.execute("SELECT amount_msat FROM notes WHERE id = ? AND spent = 0", (note_id,)).fetchone()
        return row[0] if row else None

    def outstanding_msat(self) -> int:
        """Total value (msat) of every currently outstanding bearer note -
        this mint's total liability, for the transparency field on the
        mint-address discovery endpoint (router._mint_address_response) and
        the frontend one-pager. Includes notes reserved by an in-flight melt
        (pending = 1): mark_pending only reserves a note, it doesn't burn it
        (see its own docstring) - it's still outstanding, per LUD-25, until
        its melt actually settles.

        Only counts notes already materialized into this table - a freshly
        paid mint invoice this mint hasn't been asked about yet (GET /w, or
        a mutating callback) still only exists as a settled row in `mints`
        (see settle_mint's lazy-materialize-on-first-lookup design, e.g.
        router._mint_settled): the spec's own minting diagram makes that
        informational GET optional, so a WALLET is never required to make
        it happen. This total is therefore a lower bound, same as every
        other lazily-resolved fact this store reports about a note."""
        row = self.conn.execute("SELECT COALESCE(SUM(amount_msat), 0) FROM notes WHERE spent = 0").fetchone()
        return row[0]

    def note_spent(self, note_id: str) -> bool:
        """Whether `note_id` names a note this mint actually issued and has
        since burned - as opposed to one that never existed at all. Burned
        rows are kept (see the class docstring), so this is exactly what
        distinguishes "already spent" from "unknown" for callers that want
        to report which."""
        row = self.conn.execute("SELECT spent FROM notes WHERE id = ?", (note_id,)).fetchone()
        return bool(row and row[0])

    def note_pending(self, note_id: str) -> bool:
        """Whether `note_id` names an outstanding note currently reserved by
        an in-flight melt (see mark_pending). Distinct from note_spent: the
        note still exists and may return to circulation (restore), but right
        now no callback may touch it - and the informational withdraw
        endpoint must say so instead of advertising it as withdrawable (see
        router.get_withdraw), which is exactly the lie a sell-during-melt
        scam needs."""
        row = self.conn.execute("SELECT pending FROM notes WHERE id = ? AND spent = 0", (note_id,)).fetchone()
        return bool(row and row[0])

    def swap(self, burn_ids: list[str], outputs: list[tuple[str, int]]) -> None:
        """Atomically burn every note in `burn_ids` and mint one fresh note
        per (id, amount) in `outputs`, in order. Per LUD-25, the output ids
        are keys the WALLET itself generated and disclosed (a swap's `p`) -
        this side never generates, sees, or persists a spend, only registers
        a note under the Q it was given. Raises ValueError - burning and
        minting nothing - if any burn id is unknown, already spent, or
        repeated (the second burn of a duplicate finds it spent by the
        first). Raises OutputCollisionError if any output is repeated or
        collides with an existing note, or names the note some mint invoice
        will credit once paid: planted there, it would block settle_mint's
        INSERT under the same key forever - bricking a paid mint for the
        price of a dust note. Raises PendingNoteError instead if any burn id
        is reserved by an in-flight melt (see mark_pending): per the spec,
        that's a distinct "pending" rejection.

        Also records this burn (see find_burn) keyed by the exact set of
        `burn_ids`, atomically alongside the burn/mint itself - LUD-25's
        Retries need this to answer a retried swap with the original result
        rather than "already in use", and recording it in the same
        transaction means a crash between burning the notes and recording
        the burn can never happen: either both happened, or neither did."""
        with self._lock:
            try:
                with self.conn:
                    self._swap_locked(burn_ids, outputs)
            except sqlite3.Error as exc:
                # exc's own text (raw sqlite3 error) is never handed back on
                # the wire - see log_internal_error
                raise ValueError(log_internal_error("Note swap failed", exc)) from exc

    def transfer_to_username(self, burn_ids: list[str], username: str, amount_msat: int, derive: "DeriveNote") -> str:
        """LUD-26's internal transfer: atomically burn `burn_ids` and credit
        `amount_msat` to the next unused note of `username`'s share (see
        _claim_index), recording the burn with `username` so a retry is
        recognised (find_burn). Returns the note credited. Raises as swap
        does, and ValueError("unknown user") if `username` is not
        registered."""
        with self._lock:
            try:
                with self.conn:
                    note_id, _ = self._claim_index(username, derive)
                    self._swap_locked(burn_ids, [(note_id, amount_msat)], to_username=username)
                    return note_id
            except sqlite3.Error as exc:
                raise ValueError(log_internal_error("Internal transfer failed", exc)) from exc

    def _swap_locked(
        self,
        burn_ids: list[str],
        outputs: list[tuple[str, int]],
        to_username: str | None = None,
    ) -> None:
        """swap's body, inside a transaction the caller holds the lock for."""
        if not outputs:
            raise ValueError("a swap mints at least one note")
        seen_burn_ids: set[str] = set()
        for note_id in burn_ids:
            if note_id in seen_burn_ids:
                raise ValueError("the same note is spent twice")
            seen_burn_ids.add(note_id)
            row = self.conn.execute("SELECT pending FROM notes WHERE id = ? AND spent = 0", (note_id,)).fetchone()
            if row is None:
                raise ValueError("already in use")
            if row[0]:
                raise PendingNoteError("pending")

        seen_mint_ids: set[str] = set()
        for note_id, _ in outputs:
            if note_id in seen_mint_ids or self._id_in_use(note_id):
                # on file, or the note some mint invoice will credit: as
                # taken as one already on file, per LUD-25
                raise OutputCollisionError(note_id)
            seen_mint_ids.add(note_id)

        for note_id in burn_ids:
            self.conn.execute("UPDATE notes SET spent = 1 WHERE id = ?", (note_id,))
        locked_at = int(time.time())
        for note_id, amount_msat in outputs:
            self.conn.execute(
                "INSERT INTO notes (id, amount_msat, locked_at) VALUES (?, ?, ?)",
                (note_id, amount_msat, locked_at),
            )
        self.conn.execute(
            "INSERT INTO burns (burn_key, id, id2, amount1_msat, amount2_msat, to_username, outputs)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                self._burn_key(burn_ids),
                outputs[0][0],
                outputs[1][0] if len(outputs) > 1 else None,
                outputs[0][1],
                outputs[1][1] if len(outputs) > 1 else None,
                to_username,
                json.dumps([[note_id, amount_msat] for note_id, amount_msat in outputs]),
            ),
        )

    @staticmethod
    def _burn_key(note_ids: list[str]) -> str:
        """Canonical identity of a burn: the note ids it spent, order
        independent (a merge's k1s can arrive in any order) but otherwise
        exact - the same set burned by two different requests is the same
        burn. Used by both swap (to record a burn) and find_burn (to look
        one up)."""
        return "|".join(sorted(note_ids))

    def find_burn(self, note_ids: list[str]) -> Burn | None:
        """If `note_ids`, as a set, were burned together by one earlier swap
        or internal transfer, what it minted (see Burn) - everything
        router.py's LUD-25 retry handling needs to answer a retried request
        with the original result instead of "already in use". None if this
        exact set of note_ids was never burned together - including when it
        only partially overlaps one, which is a genuine conflict, not a
        replay, and must still fail normally."""
        row = self.conn.execute(
            "SELECT id, id2, amount1_msat, amount2_msat, to_username, outputs FROM burns WHERE burn_key = ?",
            (self._burn_key(note_ids),),
        ).fetchone()
        if row is None:
            return None
        note_id, note_id2, amount1_msat, amount2_msat, to_username, outputs_json = row
        if outputs_json is not None:
            outputs = [(str(i), int(a)) for i, a in json.loads(outputs_json)]
        else:
            # a burn from before swaps had at most two outputs
            outputs = [(note_id, amount1_msat)]
            if note_id2 is not None and amount2_msat is not None:
                outputs.append((note_id2, amount2_msat))
        return Burn(outputs, to_username)

    def record_melt(self, payment_hash: str, pr: str, note_id: str) -> str:
        """Record a melt of `note_id` into `pr`, keyed by its payment_hash,
        and return its LUD-21 verify token - for LUD-25's melt verify
        (router.verify_invoice), which needs `pr` back long after the note
        that funded it is burned and its own pending-melt bookkeeping
        (mark_pending/finalize_melt) is gone. A melt into an invoice an
        earlier melt failed to pay keeps that row, and gets a token of its
        own: the failed melt's was revoked when its note was restored."""
        with self._lock, self.conn:
            self.conn.execute("INSERT OR IGNORE INTO melts (payment_hash, pr) VALUES (?, ?)", (payment_hash, pr))
            return self._issue_token(payment_hash, "melt", note_id)

    def _issue_token(self, payment_hash: str, kind: VerifyKind, note_id: str | None = None) -> str:
        """An unguessable LUD-21 verify token for `payment_hash`: LUD-25
        forbids deriving one from the invoice, which others may know.
        Caller holds the lock and the transaction."""
        token = secrets.token_hex(16)
        self.conn.execute(
            "INSERT INTO verify_tokens (token, payment_hash, kind, note_id) VALUES (?, ?, ?, ?)",
            (token, payment_hash, kind, note_id),
        )
        return token

    def mint_token(self, payment_hash: str) -> str:
        """The verify token of the mint invoice `payment_hash`, issued the
        first time it is asked for, so a retried mint request is answered
        with the same one."""
        with self._lock, self.conn:
            row = self.conn.execute(
                "SELECT token FROM verify_tokens WHERE payment_hash = ? AND kind = 'mint'", (payment_hash,)
            ).fetchone()
            return row[0] if row else self._issue_token(payment_hash, "mint")

    def verify_token(self, token: str) -> tuple[str, VerifyKind] | None:
        """(payment_hash, kind) a verify token was handed out for, or None."""
        row = self.conn.execute(
            "SELECT payment_hash, kind FROM verify_tokens WHERE token = ?", (token.lower(),)
        ).fetchone()
        return (row[0], row[1]) if row else None

    def accepted_melt(self, note_id: str, pr: str) -> str | None:
        """The verify token of the melt of `note_id` into `pr` this mint
        accepted, while that melt stands: in flight, or settled and the note
        burned by it - a melt into this mint's own address fee invoice
        included. None once its payment failed and the note was restored,
        or if there never was one. LUD-25 answers a retry with the original
        OK, the same `verify` included."""
        row = self.conn.execute(
            "SELECT t.token FROM verify_tokens t"
            " JOIN notes n ON n.id = t.note_id"
            " LEFT JOIN melts m ON t.kind = 'melt' AND m.payment_hash = t.payment_hash"
            " LEFT JOIN address_fees f ON t.kind = 'address_fee' AND f.payment_hash = t.payment_hash"
            " WHERE t.note_id = ? AND t.kind IN ('melt', 'address_fee')"
            " AND lower(trim(COALESCE(m.pr, f.pr))) = lower(trim(?))"
            " AND ((n.pending = 1 AND n.spent = 0 AND n.pending_payment_hash = t.payment_hash)"
            "      OR (n.spent = 1 AND (m.settled = 1 OR f.paid = 1)))",
            (note_id, pr),
        ).fetchone()
        return row[0] if row else None

    def melt_pending(self, payment_hash: str) -> bool:
        """Whether a melt paying `payment_hash` still holds notes reserved:
        its payment is in flight."""
        return (
            self.conn.execute(
                "SELECT 1 FROM notes WHERE pending = 1 AND spent = 0 AND pending_payment_hash = ?",
                (payment_hash,),
            ).fetchone()
            is not None
        )

    def melt_pr(self, payment_hash: str) -> str | None:
        """The invoice a melt paid into (LUD-25 verify's `pr` field), or
        None if this mint never recorded a melt for that payment_hash."""
        row = self.conn.execute("SELECT pr FROM melts WHERE payment_hash = ?", (payment_hash,)).fetchone()
        return row[0] if row else None

    def mark_melt_settled(self, payment_hash: str) -> None:
        """Records that this melt's outgoing payment has been positively
        confirmed settled - called once (router._melt_pay/
        reconcile_pending_melts) right alongside the finalize_melt that
        burns its note(s) for good, since at that point this mint has
        already independently established the outcome (either pay_invoice's
        own success response, or a since-confirmed is_payment_complete
        retry) and has no reason to re-derive it later.

        This is what LUD-25 melt verify (router._melt_settled) checks
        first, before ever re-querying the funding source: right after a
        payment lands, a live is_payment_complete call can still lag or
        answer inconsistently for a moment (a backend's own payment record
        catching up asynchronously - see is_payment_complete's own
        docstring), which would otherwise make verify report `settled:
        false` for a melt this mint itself already knows completed."""
        with self._lock, self.conn:
            self.conn.execute("UPDATE melts SET settled = 1 WHERE payment_hash = ?", (payment_hash,))

    def melt_settled(self, payment_hash: str) -> bool:
        """Whether mark_melt_settled has already confirmed this melt
        locally - the fast, authoritative path router._melt_settled checks
        before falling back to a live is_payment_complete call."""
        row = self.conn.execute("SELECT settled FROM melts WHERE payment_hash = ?", (payment_hash,)).fetchone()
        return bool(row and row[0])

    def mark_pending(self, note_ids: list[str], payment_hash: str) -> None:
        """Reserve `note_ids` for an in-flight melt without burning them yet.
        Per the spec, SERVICE MUST NOT burn a melted k1 until its outgoing
        payment actually settles, but every other callback naming one of
        these ids meanwhile (another melt, a rotate, a split, a merge) MUST
        be rejected with reason "pending" - see swap and this method's
        raises. All-or-nothing, like swap. Follow with finalize_melt once
        the payment settles, or restore if it doesn't - or, if the process
        stops before either happens, reconcile_pending_melts picks up
        `payment_hash` (persisted alongside the reservation, since that's
        what a later confirmation check needs) at the next boot."""
        with self._lock, self.conn:
            for note_id in note_ids:
                row = self.conn.execute("SELECT pending FROM notes WHERE id = ? AND spent = 0", (note_id,)).fetchone()
                if row is None:
                    raise ValueError("already in use")
                if row[0]:
                    raise PendingNoteError("pending")
            # payments are keyed by hash: an invoice another melt is paying,
            # or paid, is refused here, atomically with the reservation -
            # that melt's payment would settle this one for free. Once it
            # failed and restored its notes, it may be melted into again
            if self.conn.execute(
                "SELECT 1 FROM notes WHERE pending = 1 AND spent = 0 AND pending_payment_hash = ?"
                " UNION SELECT 1 FROM melts WHERE payment_hash = ? AND settled = 1",
                (payment_hash, payment_hash),
            ).fetchone():
                raise InvoiceUsedError()
            for note_id in note_ids:
                self.conn.execute(
                    "UPDATE notes SET pending = 1, pending_payment_hash = ? WHERE id = ?", (payment_hash, note_id)
                )

    def finalize_melt(self, note_ids: list[str]) -> None:
        """Burn notes for good once their melt's outgoing payment has
        settled (or is confirmed/assumed unrecoverable - see router.py) -
        the counterpart to mark_pending that actually spends them. A melt
        mints nothing, unlike swap."""
        with self._lock, self.conn:
            for note_id in note_ids:
                self.conn.execute(
                    "UPDATE notes SET spent = 1, pending = 0, pending_payment_hash = NULL WHERE id = ?", (note_id,)
                )

    def restore(self, note_ids: list[str]) -> None:
        """Release notes reserved by mark_pending after their melt's
        outgoing payment failed (and is confirmed not to have gone through)
        - the notes were never burned, so this just clears the reservation,
        leaving them outstanding again."""
        with self._lock, self.conn:
            hashes = set()
            for note_id in note_ids:
                row = self.conn.execute(
                    "SELECT pending_payment_hash FROM notes WHERE id = ? AND pending = 1 AND spent = 0", (note_id,)
                ).fetchone()
                if row is not None and row[0] is not None:
                    hashes.add(row[0])
                self.conn.execute("UPDATE notes SET pending = 0, pending_payment_hash = NULL WHERE id = ?", (note_id,))
            # the failed melt's verify answers "Not found" from now on, and a
            # melt of the same note into the same pr is a new one, with a
            # token of its own (LUD-25)
            for payment_hash in hashes:
                if not self.conn.execute(
                    "SELECT 1 FROM notes WHERE pending = 1 AND spent = 0 AND pending_payment_hash = ?",
                    (payment_hash,),
                ).fetchone():
                    self.conn.execute(
                        "DELETE FROM verify_tokens WHERE payment_hash = ? AND kind = 'melt'", (payment_hash,)
                    )

    def pending_melts(self) -> dict[str, list[str]]:
        """Every note currently reserved by an in-flight melt (see
        mark_pending), grouped by the payment_hash their outgoing payment
        was for - every note_id burned together into one melt shares the
        same hash, the same grouping mark_pending itself received. A note
        only shows up here across a restart if its melt's outcome was never
        resolved before the process stopped (a crash, or _melt_pay's own
        left-pending fallback for a genuinely unconfirmable outcome - see
        its docstring); reconcile_pending_melts is what resolves it.
        Excludes pre-migration pending rows with no recorded hash (see the
        ALTER TABLE note above) - nothing else can look their invoice up."""
        grouped: dict[str, list[str]] = {}
        for note_id, payment_hash in self.conn.execute(
            "SELECT id, pending_payment_hash FROM notes WHERE pending = 1 AND spent = 0"
        ):
            if payment_hash is not None:
                grouped.setdefault(payment_hash, []).append(note_id)
        return grouped

    def register_username(self, username: str, cx1_hex: str, xp_hex: str, nostr_pubkey_hex: str | None = None) -> None:
        """Claims `username` for a share, `cx1_hex` = hex(chain_code || P)
        (LUD-26). Never overwrites: raises ValueError("already registered")
        for a registered `username`, and ValueError("cx1 already used") for
        a share whose x(P), `xp_hex`, this mint ever accepted before, so a
        captured proof never applies twice. router.py gates every call behind
        the share's own ownership proof.

        `nostr_pubkey_hex`, if given, doubles `username` as a NIP-05 name
        (see nostr_pubkey/router.get_nip05) - a WALLET-supplied npub,
        decoded, orthogonal to cx1."""
        with self._lock, self.conn:
            # LUD-26 answers a used share before a taken username
            self._accept_key(xp_hex)
            if self._username_taken(username):
                raise ValueError("already registered")
            self.conn.execute(
                "INSERT INTO usernames (username, cx1, nostr_pubkey, next_index) VALUES (?, ?, ?, 0)",
                (username, cx1_hex, nostr_pubkey_hex),
            )

    def _username_taken(self, username: str, now: int | None = None) -> bool:
        """Whether `username` is registered, or held for an address fee
        whose invoice is unpaid and unexpired (LUD-26). Caller holds the
        lock."""
        now = int(time.time()) if now is None else now
        return (
            self.conn.execute(
                "SELECT 1 FROM usernames WHERE username = ?"
                " UNION SELECT 1 FROM address_fees WHERE username = ? AND paid = 0 AND expires_at > ?",
                (username, username, now),
            ).fetchone()
            is not None
        )

    def username_taken(self, username: str) -> bool:
        with self._lock:
            return self._username_taken(username)

    def hold_username(
        self,
        payment_hash: str,
        pr: str,
        username: str,
        cx1_hex: str,
        xp_hex: str,
        nostr_pubkey_hex: str | None,
        amount_msat: int,
        expires_at: int,
    ) -> None:
        """Holds `username` for a registration until its address fee
        invoice `payment_hash` is paid (settle_address_fee), or releases it
        once that expires at `expires_at` unpaid (LUD-26). Refuses what
        register_username refuses, and accepts the share key now, so a
        captured proof never applies again even if the invoice lapses. The
        caller has already checked the proof."""
        with self._lock, self.conn:
            self._accept_key(xp_hex)
            if self._username_taken(username):
                raise ValueError("already registered")
            self.conn.execute(
                "INSERT INTO address_fees (payment_hash, pr, username, cx1, nostr_pubkey, amount_msat,"
                " created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (payment_hash, pr, username, cx1_hex, nostr_pubkey_hex, amount_msat, int(time.time()), expires_at),
            )

    def address_fee(self, payment_hash: str) -> tuple[str, str, int, int, bool] | None:
        """(pr, username, amount_msat, expires_at, paid) of the address fee
        invoice `payment_hash`, paid or not, or None if this mint never
        issued one under it."""
        row = self.conn.execute(
            "SELECT pr, username, amount_msat, expires_at, paid FROM address_fees WHERE payment_hash = ?",
            (payment_hash,),
        ).fetchone()
        return (row[0], row[1], row[2], row[3], bool(row[4])) if row else None

    def held_address_fees(self, created_since: int, limit: int, now: int | None = None) -> list[str]:
        """Payment hashes of the `limit` newest address fee invoices created
        at or after `created_since` that are still unpaid and unexpired -
        what router.settle_polled_mints asks the funding source about. A
        registration costs nothing until paid, so the poll must not grow
        with them, same as pending_polled_mints; an older one still settles
        when its username is looked up (held_address_fee).

        Expired-but-unpaid invoices are included: a payment can settle an
        HTLC accepted just before expiry, and settle_address_fee never
        checks the expiry for exactly that reason."""
        rows = self.conn.execute(
            "SELECT payment_hash FROM address_fees WHERE paid = 0 AND created_at >= ?"
            " ORDER BY created_at DESC LIMIT ?",
            (created_since, limit),
        ).fetchall()
        return [row[0] for row in rows]

    def held_address_fee(self, username: str) -> str | None:
        """The payment hash of the unpaid address fee `username` is held
        for, or None if it is not held."""
        row = self.conn.execute(
            "SELECT payment_hash FROM address_fees WHERE username = ? AND paid = 0 AND expires_at > ?",
            (username, int(time.time())),
        ).fetchone()
        return row[0] if row else None

    def settle_address_fee(self, payment_hash: str) -> tuple[str, bool] | None:
        """Registers the username a paid address fee held: (username,
        registered), or None if the invoice was settled before or is
        unknown. Never checks the expiry - the payment was claimed while
        the hold stood - so `registered` is False only if the hold lapsed
        and somebody else took the username before this settlement was
        seen: the fee is kept and nothing is registered."""
        with self._lock, self.conn:
            return self._settle_address_fee(payment_hash)

    def _settle_address_fee(self, payment_hash: str) -> tuple[str, bool] | None:
        """settle_address_fee's body. Caller holds the lock and the
        transaction."""
        cursor = self.conn.execute(
            "UPDATE address_fees SET paid = 1 WHERE payment_hash = ? AND paid = 0", (payment_hash,)
        )
        if cursor.rowcount != 1:
            return None
        username, cx1_hex, nostr_pubkey_hex = self.conn.execute(
            "SELECT username, cx1, nostr_pubkey FROM address_fees WHERE payment_hash = ?", (payment_hash,)
        ).fetchone()
        # its own hold is paid now, so only a registration (or another
        # hold, once this one lapsed) can stand in the way
        if self._username_taken(username):
            return username, False
        self.conn.execute(
            "INSERT INTO usernames (username, cx1, nostr_pubkey, next_index) VALUES (?, ?, ?, 0)",
            (username, cx1_hex, nostr_pubkey_hex),
        )
        return username, True

    def pay_address_fee_with_notes(self, burn_ids: list[str], payment_hash: str, paid_msat: int) -> tuple[str, str]:
        """Pays the address fee invoice `payment_hash` with notes this mint
        issued (LUD-26 lets a WALLET melt one into it): burns `burn_ids` and
        registers the held username, all in one transaction, nothing routed.
        The invoice must be unpaid, unexpired and for exactly `paid_msat`,
        what the melt pays of the notes' value (the router checks it is
        within LUD-25's melt bounds), and the username still free to
        register - otherwise ValueError, burning nothing. Raises as swap
        does for a burn id that is unknown, spent, repeated or pending.
        Returns the username registered and the melt's verify token."""
        with self._lock, self.conn:
            if (
                self.conn.execute(
                    "SELECT 1 FROM address_fees WHERE payment_hash = ? AND paid = 0 AND expires_at > ?"
                    " AND amount_msat = ?",
                    (payment_hash, int(time.time()), paid_msat),
                ).fetchone()
                is None
            ):
                raise ValueError("This address fee invoice is no longer payable.")
            seen: set[str] = set()
            for note_id in burn_ids:
                if note_id in seen:
                    raise ValueError("the same note is spent twice")
                seen.add(note_id)
                row = self.conn.execute("SELECT pending FROM notes WHERE id = ? AND spent = 0", (note_id,)).fetchone()
                if row is None:
                    raise ValueError("already in use")
                if row[0]:
                    raise PendingNoteError("pending")
            settled = self._settle_address_fee(payment_hash)
            if settled is None or not settled[1]:
                # the hold stood a moment ago: never burn for nothing. The
                # raise rolls the whole transaction back, `paid` included
                raise ValueError("already registered")
            for note_id in burn_ids:
                self.conn.execute("UPDATE notes SET spent = 1 WHERE id = ?", (note_id,))
            # a melt names one note: the token its retry finds
            token = self._issue_token(payment_hash, "address_fee", burn_ids[0] if len(burn_ids) == 1 else None)
            return settled[0], token

    def registration_of(self, cx1_hex: str, now: int | None = None) -> tuple[str, str | None] | None:
        """The username the share `cx1_hex` (as on file: hex(chain_code ||
        P)) is registered under, with None, or held for with its address
        fee invoice still unpaid and unexpired, with that invoice - or None
        if neither (LUD-26's retry and check compare a cx1 decoded)."""
        now = int(time.time()) if now is None else now
        row = self.conn.execute("SELECT username FROM usernames WHERE cx1 = ?", (cx1_hex,)).fetchone()
        if row is not None:
            return row[0], None
        row = self.conn.execute(
            "SELECT username, pr FROM address_fees WHERE cx1 = ? AND paid = 0 AND expires_at > ?",
            (cx1_hex, now),
        ).fetchone()
        return (row[0], row[1]) if row else None

    def key_accepted(self, xp_hex: str) -> bool:
        """Whether this mint ever accepted a share with this x(P), a hold
        released unpaid included (LUD-26's "cx1 already used")."""
        return self.conn.execute("SELECT 1 FROM accepted_keys WHERE xp = ?", (xp_hex,)).fetchone() is not None

    def list_shares(self) -> list[tuple[str, int]]:
        """(cx1 hex, next_index) of every registered username's share: what
        LUD-26's refusal of a mint comment naming a share's next keys
        derives them from."""
        return [(row[0], row[1]) for row in self.conn.execute("SELECT cx1, next_index FROM usernames")]

    def update_username(self, username: str, cx1_hex: str, xp_hex: str) -> None:
        """Moves a registered `username` to a new share without ever freeing
        it (LUD-26's PUT), auto-minting from the new share's index 0 on.
        Raises ValueError("unknown user") if it is not registered, and
        ValueError("cx1 already used") as register_username does."""
        with self._lock, self.conn:
            if not self.conn.execute("SELECT 1 FROM usernames WHERE username = ?", (username,)).fetchone():
                raise ValueError("unknown user")
            self._accept_key(xp_hex)
            self.conn.execute("UPDATE usernames SET cx1 = ?, next_index = 0 WHERE username = ?", (cx1_hex, username))

    def _accept_key(self, xp_hex: str) -> None:
        """Records a share key as accepted, refusing one accepted before.
        Caller holds the lock and the transaction."""
        if self.conn.execute("INSERT OR IGNORE INTO accepted_keys (xp) VALUES (?)", (xp_hex,)).rowcount != 1:
            raise ValueError("cx1 already used")

    def delete_username(self, username: str) -> None:
        """Frees `username` entirely - it goes back to being unclaimed,
        first-come-first-served for anyone (see router.py's DELETE
        /.well-known/lnurlp/{username}, which gates this behind the
        ownership proof of the share on file). Its share stays accepted, so
        it is never registered again. A no-op if it was never claimed."""
        with self._lock, self.conn:
            self.conn.execute("DELETE FROM usernames WHERE username = ?", (username,))

    def username_branch(self, username: str) -> str | None:
        """The cx1 hex registered under `username` - hex(chain_code || P),
        or hex(x(P) || chain_code) for one registered before LUD-26 - or
        None if it was never claimed."""
        row = self.conn.execute("SELECT cx1 FROM usernames WHERE username = ?", (username,)).fetchone()
        return row[0] if row else None

    def nostr_pubkey(self, username: str) -> str | None:
        """The hex Nostr pubkey `username` registered (see
        register_username), or None if it was never claimed, or was claimed
        with no npub - both are "not a NIP-05 name" to router.get_nip05."""
        row = self.conn.execute("SELECT nostr_pubkey FROM usernames WHERE username = ?", (username,)).fetchone()
        return row[0] if row else None

    def _claim_index(self, username: str, derive: "DeriveNote") -> tuple[str, int]:
        """Picks and reserves the next usable note on `username`'s share -
        LUD-26's Crediting: `derive(cx1_hex, i)` (router._share_note_id) is
        tried from the persisted next_index on, skipping any index that
        derives no key or whose note is outstanding, previously burned, or
        some unpaid mint's, so a skipped index answers "already in use" and
        a recovery scan counts it as used. Persists next_index past the
        winner and returns (pk_hex, index). Caller holds the lock and the
        transaction. Raises ValueError("unknown user") if `username` is not
        registered."""
        row = self.conn.execute("SELECT cx1, next_index FROM usernames WHERE username = ?", (username,)).fetchone()
        if row is None:
            raise ValueError("unknown user")
        cx1_hex, index = row
        while True:
            pk_hex = derive(cx1_hex, index)
            if pk_hex is not None and not self._id_in_use(pk_hex):
                break
            index += 1
        self.conn.execute("UPDATE usernames SET next_index = ? WHERE username = ?", (index + 1, username))
        return pk_hex, index


# a registered share's note at an index, from the cx1 hex on file: hex(Q),
# or None for an index that derives no key (router._share_note_id)
DeriveNote = Callable[[str, int], "str | None"]

notes = NoteStore(settings.database_path)
