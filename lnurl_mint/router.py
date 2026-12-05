import asyncio
import json
import logging
import re
import threading
import time
from hashlib import sha256
from http import HTTPStatus
from typing import Awaitable, Callable
from urllib.parse import parse_qsl

import bolt11
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request

from . import bech32m, derivation, spend
from . import nostr as nostr_module
from .config import canonical_domain, settings
from .db import MINT_INVOICE_EXPIRY_SECONDS, NoteState, OutputCollisionError, PendingNoteError, notes
from .error_handler import LnurlErrorResponseHandler
from .errors import log_internal_error
from .mint_log import log_melt, log_mint
from .models import (
    CheckCx1Response,
    InternalTransferResponse,
    LnurlcashCredit,
    LnurlcashFees,
    LnurlcashNote,
    LnurlcashPay,
    LnurlErrorResponse,
    LnurlMintAddressResponse,
    LnurlPayActionResponse,
    LnurlPayResponse,
    LnurlPayVerifyResponse,
    LnurlWithdrawResponse,
    Nip05Response,
    RegisterUsernameResponse,
    WithdrawSuccessResponse,
)
from .node import (
    LightningBackendConfig,
    cached_fetch_node_info,
    create_invoice,
    invoice_preimage,
    is_invoice_settled,
    is_payment_complete,
    pay_invoice,
    payment_preimage,
)
from .signing import mint_pubkey, sign_note, verify_register_signature

router = APIRouter()
router.route_class = LnurlErrorResponseHandler


def _funding_source() -> LightningBackendConfig:
    funding_source = settings.funding_source()
    if not funding_source.backend:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "This mint's funding source is not configured.")
    return funding_source


# backoff between is_payment_complete retries, when pay_invoice's own
# outcome was ambiguous - gives a momentary funding-source hiccup (the one
# case a retry can actually fix) a chance to clear before _melt_pay gives
# up and leaves the notes pending for manual reconciliation. ~31s total.
_CONFIRMATION_RETRY_DELAYS_SECONDS = (1, 2, 4, 8, 16)

# payment hashes with a live, in-process melt attempt - registered by
# get_withdraw_callback the moment mark_pending succeeds (before the
# response goes out and the background task even starts) and dropped by
# _melt_pay when it finishes. reconcile_pending_melts skips these: for a
# live attempt the funding source can legitimately report "payment
# unknown" (lnd's TrackPaymentV2 404, cln's empty listpays) simply because
# pay_invoice's RPC hasn't landed yet, and restoring the note then frees
# it while its payment is still going out - a double spend (regression
# tests: tests/test_poc_reconcile_inflight_race.py). A note left pending
# by a crashed or restarted process is never in this map (background tasks
# don't survive a restart), so reconcile still picks those up exactly as
# before. Refcounted: two melts of different notes into the same invoice
# share one payment hash. All normal access is on the event loop, but the
# lock keeps the refcount correct when tests drive requests from threads.
_in_flight_melts: dict[str, int] = {}
_in_flight_melts_lock = threading.Lock()


def _track_melt_start(payment_hash: str) -> None:
    with _in_flight_melts_lock:
        _in_flight_melts[payment_hash] = _in_flight_melts.get(payment_hash, 0) + 1


def _track_melt_end(payment_hash: str) -> None:
    with _in_flight_melts_lock:
        remaining = _in_flight_melts.get(payment_hash, 0) - 1
        if remaining > 0:
            _in_flight_melts[payment_hash] = remaining
        else:
            _in_flight_melts.pop(payment_hash, None)


def _melt_in_flight(payment_hash: str) -> bool:
    with _in_flight_melts_lock:
        return payment_hash in _in_flight_melts


async def _confirm_payment(
    payment_hash: str, funding_source: LightningBackendConfig, delays: tuple[int, ...] | None = None
) -> bool | None:
    """Retries is_payment_complete with backoff, returning its definitive
    True/False once it manages to answer, or None if every attempt raised.
    Isolated from _melt_pay's own try/except so a still-failing funding
    source doesn't get mistaken for one that answered False.

    `delays` defaults (via None, resolved here rather than bound as the
    parameter's own default - a module-level default would be captured
    once at import time, permanently, deaf to tests monkeypatching the
    module constant afterward) to the melt-time backoff, appropriate for a
    live request a wallet is waiting on. reconcile_pending_melts passes
    `()` instead - a single attempt per pending note - since retrying
    there would make a boot with several stuck notes take minutes; the
    next boot is itself the retry for whatever still can't be confirmed."""
    if delays is None:
        delays = _CONFIRMATION_RETRY_DELAYS_SECONDS
    for delay in (0, *delays):
        if delay:
            await asyncio.sleep(delay)
        try:
            return await is_payment_complete(payment_hash, funding_source)
        except Exception as exc:
            logging.warning("confirm payment %s: attempt failed, retrying: %s", payment_hash, exc)
    return None


async def _melt_pay(
    note_ids: list[str],
    pr: str,
    decoded: bolt11.types.Bolt11,
    funding_source: LightningBackendConfig,
    paid_msat: int,
    value_msat: int,
) -> None:
    """Pays `pr` from `note_ids`, which the caller (get_withdraw_callback)
    has already validated and reserved via NoteStore.mark_pending - *after*
    that caller has already replied {"status": "OK"} to the wallet. Per
    LUD-03 step 6, SERVICE responds immediately and only then attempts the
    payment asynchronously, so this runs as a FastAPI BackgroundTask and
    has no way left to report back to the wallet: every path below must
    itself decide finalize (NoteStore.finalize_melt, burns the notes for
    good), restore (NoteStore.restore, leaves them outstanding again), or -
    when neither can be justified - leave them pending for an operator to
    resolve by hand once they've confirmed the true outcome directly
    against the funding source. Never raise. A failure only a
    wallet-visible retry could otherwise fix (e.g. paying a completely
    different invoice) has no such mechanism here - the wallet learns of a
    failed melt only by its own invoice never getting paid, per spec.

    Finalizes only once the payment is positively confirmed settled, and
    restores only once it's positively confirmed not to have gone through.
    A bearer note MUST NOT be destroyed on a guess: if the outcome can't be
    established either way even after _confirm_payment's retries, the
    notes are left pending (see log_internal_error's reference id) rather
    than assumed one way or the other - the note stays frozen and unusable
    until an operator restores or finalizes it manually, but never
    disappears on its own.

    A PaymentFailed from pay_invoice is a clean failure *response*, not
    proof no HTLC remains outstanding - a malicious payee holding a hodl
    invoice can make the funding source give up and report exactly this
    kind of failure while still holding an already-sent HTLC open (see
    PaymentFailed's own docstring). It's therefore handled the same as any
    other raise below: still confirmed independently before anything is
    restored, never treated as reason enough on its own."""
    # an amountless invoice is told what to pay; one with an amount pays it
    amount_for_invoice = paid_msat if decoded.amount_msat is None else None

    try:
        try:
            result = await pay_invoice(pr, funding_source, _melt_fee_limit_msat(value_msat), amount_for_invoice)
        except Exception as exc:
            if not decoded.has_payment_hash:
                log_internal_error(
                    f"melt {note_ids}: error paying invoice, nothing to confirm against - left pending", exc
                )
                return
            completed = await _confirm_payment(decoded.payment_hash, funding_source)
            if completed is None:
                log_internal_error(
                    f"melt {note_ids}: could not confirm payment status after retries - left pending", exc
                )
                return
            if not completed:
                logging.info("melt %s: confirmed not paid (%s) - restoring", note_ids, exc)
                notes.restore(note_ids)
                return
            notes.finalize_melt(note_ids)
            notes.mark_melt_settled(decoded.payment_hash)
            # routing fee unknown here - confirmed via is_payment_complete
            # (a status check), not pay_invoice's own response, which is the
            # only place either backend reports the fee actually paid
            log_melt(note_ids, paid_msat, None)
            return

        notes.finalize_melt(note_ids)
        if decoded.has_payment_hash:
            notes.mark_melt_settled(decoded.payment_hash)
        log_melt(note_ids, paid_msat, result.fee_msat)
    finally:
        # the attempt is over, whatever its outcome - drop the in-flight
        # registration (see _in_flight_melts) so a note this left pending
        # becomes visible to reconcile_pending_melts again
        _track_melt_end(decoded.payment_hash)


async def reconcile_pending_melts(funding_source: LightningBackendConfig) -> None:
    """Resolves every note _melt_pay left pending without resolving (see
    NoteStore.pending_melts) - a note only ends up there if its melt's
    outgoing payment outcome couldn't be established, whether from a crash
    mid-melt, a restart before the background task finished, or _melt_pay's
    own left-pending fallback for a genuinely unconfirmable outcome (see
    its docstring). Called from server.py's lifespan at boot and from its
    monitor on every healthy tick, so an operator doesn't have to resolve
    these by hand - just keep the funding source up. Same
    confirm-before-acting discipline as _melt_pay: a note that still can't
    be confirmed here is logged and left exactly as it was, to be retried
    at the next tick or boot.

    Notes whose melt attempt is still live IN THIS process are skipped (see
    _in_flight_melts): for those, the funding source can report "payment
    unknown" - lnd's TrackPaymentV2 404, cln's empty listpays - simply
    because pay_invoice's RPC hasn't landed yet, and a restore here would
    free the note while its payment is still going out (a double spend -
    regression tests: tests/test_poc_reconcile_inflight_race.py). Their own
    _melt_pay resolves them."""
    for payment_hash, note_ids in notes.pending_melts().items():
        if _melt_in_flight(payment_hash):
            continue
        completed = await _confirm_payment(payment_hash, funding_source, delays=())
        if completed is None:
            # same log_internal_error as _melt_pay's own left-pending case
            # (not just logging.warning) - otherwise a note that outlives
            # its original melt (interrupted by a restart before that
            # melt's own 31s of retries finished) never reaches error.log
            # at all: every later boot's reconcile attempt would hit this
            # same still-unconfirmed outcome and only ever warn to stdout,
            # forever, with no durable record anywhere an operator would
            # find it
            log_internal_error(
                f"reconcile: melt {note_ids} still unconfirmed at boot - left pending",
                RuntimeError(f"is_payment_complete could not confirm payment_hash={payment_hash}"),
            )
            continue
        if completed:
            # fetched before finalize_melt, which marks these spent - a
            # spent note's own value is no longer readable afterward
            amount_msat = sum(notes.note_amount(note_id) or 0 for note_id in note_ids)
            notes.finalize_melt(note_ids)
            notes.mark_melt_settled(payment_hash)
            logging.info("reconcile: melt %s confirmed paid at boot - finalized", note_ids)
            # routing fee unknown here too, same reason as _melt_pay's own
            # is_payment_complete-confirmed path
            log_melt(note_ids, amount_msat, None)
        else:
            notes.restore(note_ids)
            logging.info("reconcile: melt %s confirmed not paid at boot - restored", note_ids)


def _created_invoice_payment_hash(pr: str) -> str:
    """The payment hash of an invoice this mint just created, read off
    the invoice itself - only reached for backends that cannot know the
    preimage at creation time (spark, whose SSP generates it; see
    node.create_invoice). A BOLT11 invoice always commits to exactly one
    payment hash, so a decode failure or a hashless invoice here is a
    malformed backend response, logged rather than trusted."""
    try:
        decoded = bolt11.decode(pr)
    except Exception as exc:
        raise HTTPException(HTTPStatus.INTERNAL_SERVER_ERROR, log_internal_error("Error decoding created invoice", exc))
    if not decoded.has_payment_hash:
        raise HTTPException(
            HTTPStatus.INTERNAL_SERVER_ERROR,
            log_internal_error("Created invoice carries no payment hash", ValueError(pr[:64])),
        )
    return decoded.payment_hash


async def _mint_settled_by_note_id(note_id: str) -> bool:
    """Whether the LUD-25 comment-protected mint whose secret hashes to
    `note_id` has settled - lazily materializes the resulting note
    (keyed by `note_id` itself, see NoteStore.settle_mint) the first
    time settlement is observed, mirroring _mint_settled's payment-hash
    path but keyed by the WALLET-chosen secret hash instead. Used by
    _note_amount_by_id as a fallback when `note_id` doesn't name a
    payment hash directly - which is always the case once a comment was
    used, since the note's id is then unrelated to the invoice that paid
    for it."""
    pending = notes.pending_mint_by_note_id(note_id)
    if pending is None:
        return False
    payment_hash, _ = pending
    funding_source = settings.funding_source()
    if not funding_source.backend:
        return False
    if not await is_invoice_settled(payment_hash, funding_source):
        return False
    net_amount_msat = notes.settle_mint(payment_hash, _share_note_id)
    if net_amount_msat is not None:
        _log_mint_settled(payment_hash, net_amount_msat)
    return True


async def _mint_settled(payment_hash: str) -> bool:
    """Whether the mint invoice `payment_hash` has ever settled - checks
    the funding source live and materializes the note (NoteStore.settle_mint)
    the first time settlement is observed. Used both to lazily resolve a
    note (see _note_amount_by_id) and by LUD-21 verify, which must keep
    reporting True forever once settled, even after the resulting note is
    later spent - unlike _note_amount_by_id, which answers a different
    question ("is there a spendable note *right now*")."""
    if notes.mint_settled(payment_hash):
        return True
    if notes.pending_mint(payment_hash) is None:
        return False
    funding_source = settings.funding_source()
    if not funding_source.backend:
        return False
    if not await is_invoice_settled(payment_hash, funding_source):
        return False
    net_amount_msat = notes.settle_mint(payment_hash, _share_note_id)
    if net_amount_msat is not None:
        # None means a concurrent request already settled this same
        # invoice first (see NoteStore.settle_mint) - only the call that
        # actually performed the transition logs it, never both
        _log_mint_settled(payment_hash, net_amount_msat)
    return True


def _log_mint_settled(payment_hash: str, net_amount_msat: int) -> None:
    pr = notes.mint_pr(payment_hash)
    gross_amount_msat = None
    if pr:
        try:
            gross_amount_msat = bolt11.decode(pr).amount_msat
        except Exception:
            gross_amount_msat = None
    fee_msat = gross_amount_msat - net_amount_msat if gross_amount_msat is not None else None
    log_mint(payment_hash, gross_amount_msat, fee_msat, net_amount_msat)


async def _mint_preimage(payment_hash: str) -> str | None:
    """Hex-encoded preimage of a settled mint invoice, fetched live from the
    funding source for LUD-21 verify - never cached locally (see db.py's
    store-hashes-not-secrets policy), so this hits the node on every call
    rather than being persisted anywhere. None if there's no funding source
    to ask, or the node lookup itself fails for any reason - verify still
    reports `settled` correctly either way, just without a preimage to
    hand over."""
    funding_source = settings.funding_source()
    if not funding_source.backend:
        return None
    try:
        preimage = await invoice_preimage(payment_hash, funding_source)
    except Exception:
        return None
    return preimage.hex() if preimage else None


async def _melt_settled(payment_hash: str) -> bool:
    """Whether a melt's outgoing payment (paying `payment_hash`) has
    settled, for LUD-25's melt verify. Checks NoteStore.melt_settled first -
    the local flag _melt_pay/reconcile_pending_melts already set once they
    positively confirmed this exact melt and burned its note(s) for good -
    before ever falling back to a live is_payment_complete call: right
    after a payment lands, the funding source's own bookkeeping can still
    lag or briefly answer inconsistently (e.g. cln's listpays reporting
    "pending" for a moment after xpay itself already returned success), and
    trusting that live call alone would then report `settled: false` for a
    melt this mint already knows completed, even with the note long spent.

    Only once the local flag is unset does this fall back to a live check
    - still with the same read-only, no-note-state-to-protect treatment as
    before: unlike _confirm_payment, which must tell "confirmed not paid"
    apart from "can't tell yet" before a note is ever restored or
    finalized, still pending, a hodl HTLC held open, or a momentary
    funding-source hiccup are all reported the same as "not settled yet"
    rather than raised - a wrong answer here never burns or restores
    anything, it only tells a third party to check back later."""
    if notes.melt_settled(payment_hash):
        return True
    funding_source = settings.funding_source()
    if not funding_source.backend:
        return False
    try:
        return await is_payment_complete(payment_hash, funding_source)
    except Exception:
        return False


async def _melt_preimage(payment_hash: str) -> str | None:
    """Hex-encoded preimage of a settled outgoing payment, fetched live for
    LUD-25 melt verify - mirrors _mint_preimage, but payment_preimage
    (node.py) looks up a payment this mint *sent* rather than an invoice it
    issued. None if there's no funding source to ask, or the lookup fails
    for any reason - verify still reports `settled` correctly either way."""
    funding_source = settings.funding_source()
    if not funding_source.backend:
        return None
    try:
        preimage = await payment_preimage(payment_hash, funding_source)
    except Exception:
        return None
    return preimage.hex() if preimage else None


async def _note_amount_by_id(note_id: str) -> int | None:
    """Value of the outstanding note with id `note_id`, or None - either it
    was never minted, or it has already been spent (rotated/split/merged/
    melted away). Materializes a note whose mint invoice has settled but
    that nothing has asked about yet (see NoteStore.settle_mint), by the
    comment it was minted under."""
    amount_msat = notes.note_amount(note_id)
    if amount_msat is not None:
        return amount_msat
    if await _mint_settled_by_note_id(note_id):
        return notes.note_amount(note_id)
    return None


class _Rejected(Exception):
    """A k1 that is no spend, or doesn't open the note it names. `reason`
    is safe to hand back (see spend.verify)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# LUD-25's fixed reasons (its "Reasons" rule): sent in exactly these cases
# and no other, since a WALLET acts on them
UNKNOWN_NOTE = "unknown note"
ALREADY_IN_USE = "already in use"
PENDING = "pending"
INSUFFICIENT_VALUE = "insufficient value"
TOO_MANY_K1 = "too many k1"
TOO_MANY_P = "too many p"

# LUD-25's floor: no mint credits, and no swap's last `p` is worth, less
MIN_NOTE_MSAT = 1000


async def _note_state(note_id: str) -> NoteState:
    """Where `note_id` stands (LUD-25's note states) - after materializing a
    note whose mint invoice settled but that nothing has asked about yet
    (see _note_amount_by_id), so a paid invoice is never mistaken for an
    open or expired one."""
    await _note_amount_by_id(note_id)
    return notes.note_state(note_id)


async def _verified_note(k1: str) -> tuple[str, NoteState]:
    """(note id, state) of the note `k1` spends, once the spend is verified
    to open it (spend.verify) - every state included, since LUD-25 answers
    each by its own (see _outstanding), and a retried burn must still be
    recognised. Raises _Rejected when `k1` is no spend, or does not open the
    note it names (a script path's own specific reason included)."""
    parsed = spend.parse(k1)
    if parsed is None:
        raise _Rejected(spend.INVALID_SPEND)
    state = await _note_state(parsed.note_id)
    reason = spend.verify(parsed, state.locked_at, settings.spend_domains())
    if reason is not None:
        raise _Rejected(reason)
    return parsed.note_id, state


def _outstanding(state: NoteState) -> int:
    """A spend's note, as long as it holds value - its value; LUD-25 answers
    the others by their state."""
    if state.kind == "outstanding":
        return state.amount_msat
    if state.kind == "pending":
        raise HTTPException(HTTPStatus.BAD_REQUEST, PENDING)
    if state.kind == "burned":
        raise HTTPException(HTTPStatus.BAD_REQUEST, ALREADY_IN_USE)
    raise HTTPException(HTTPStatus.BAD_REQUEST, UNKNOWN_NOTE)


def _fresh(state: NoteState) -> None:
    """A swap's `p` or a mint `comment`: its Q must be unknown (LUD-25)."""
    if state.kind == "pending":
        raise HTTPException(HTTPStatus.BAD_REQUEST, PENDING)
    if state.kind != "unknown":
        raise HTTPException(HTTPStatus.BAD_REQUEST, ALREADY_IN_USE)


def melt_bounds(value_msat: int) -> tuple[int, int]:
    """(minWithdrawable, maxWithdrawable) of a note worth `value_msat`: the
    value rounded down to whole satoshis, and the value (luds b071263), so a
    WALLET that invoices only in whole sats can still melt a note with a
    msat remainder - this mint keeps what the `pr` leaves."""
    return value_msat - value_msat % 1000, value_msat


def _melt_amount_reason(value_msat: int) -> str:
    low, high = melt_bounds(value_msat)
    if low == high:
        return f"Invoice must be for {high} msat, or amountless."
    return f"Invoice must be for {low} to {high} msat, or amountless."


def _min_sendable_msat() -> int:
    """The smallest `amount` worth advertising as `minSendable`: one whose
    credit clears both settings.min_mint_msat and LUD-25's 1000 msat floor
    (see Settings.gross_up_msat), never below settings.min_sendable_msat.
    Advertising less would make paying the advertised minimum bounce."""
    floor = max(settings.min_mint_msat, MIN_NOTE_MSAT)
    return max(settings.min_sendable_msat, settings.gross_up_msat(floor))


def max_mintable_msat() -> int:
    """The largest a freshly minted note's own value can reach: the credit
    of the advertised maxSendable (see Settings.mint_credit_msat). Public
    because the mint-address discovery response and the frontend's own
    mint-limits display both need this exact number, not just router.py."""
    return settings.mint_credit_msat(settings.max_sendable_msat)


def _melt_fee_limit_msat(amount_msat: int) -> int:
    """The routing-fee budget for melting a note worth `amount_msat`. LUD-25
    has this mint pay a melt's routing from the fees minting collected, and
    spend up to floor(value * ppm / 1e6) before failing it; this is more
    generous still - 0.5%, at least 5000 msat, or what a mint of that value
    withholds, whichever is most - since a melt that fails for want of
    budget only restores the note, and a fee-free or low-fee mint's melts
    must not start failing to route just because their configured fee alone
    would be too tight a cap for a large note."""
    return max(round(amount_msat * 0.005), 5000, amount_msat - settings.mint_credit_msat(amount_msat))


def _zaps_offered() -> bool:
    """NIP-57 zaps need a Nostr key to sign receipts with and a funding
    source that can bind an invoice to a description hash - lnd and cln
    can, spark cannot (see spark._create_invoice_spark)."""
    return settings.nostr_key is not None and settings.funding_source().backend in ("lnd", "cln")


# An unpaid zap invoice is polled for settlement this long after it was
# issued, and only this many of the newest per round. A zapping client
# pays at once or not at all, and anyone can mint unpaid zap invoices for
# free (a self-signed request is a valid one), so the poll must not grow
# with them. A zap paid outside the window still mints on the next
# lookup or verify as any invoice does; it just gets no receipt.
_ZAP_POLL_WINDOW_SECONDS = 60 * 60
_ZAP_POLL_LIMIT = 100


async def settle_polled_mints(now: int | None = None) -> None:
    """Settle every recently issued invoice only a poll can settle (see
    NoteStore.pending_polled_mints): a zap's, and a registered Lightning
    Address's, whose note is picked when it settles (LUD-26's Crediting) so
    no lookup can name it before then. Run every ZAP_POLL_INTERVAL_SECONDS
    by server.py."""
    now = int(time.time()) if now is None else now
    for payment_hash in notes.pending_polled_mints(now - _ZAP_POLL_WINDOW_SECONDS, _ZAP_POLL_LIMIT):
        await _mint_settled(payment_hash)
    # LUD-26's address fees: a held username is registered once its fee is
    # paid. Bounded like the zap poll, since a registration is free to
    # request; an older hold settles when its address is looked up
    for payment_hash in notes.held_address_fees(now - _ZAP_POLL_WINDOW_SECONDS, _ZAP_POLL_LIMIT):
        await _address_fee_settled(payment_hash)


async def publish_zap_receipts(funding_source: LightningBackendConfig, now: int | None = None) -> int:
    """Settle every recently issued zap invoice the funding source says
    was paid (the note lands on the username's branch exactly as any
    other payment does), then publish a kind 9735 receipt for each
    settled zap that has none yet: to the relays the zap request named
    plus NOSTR_RELAYS. A receipt that no relay takes stays unpublished
    and is retried next round. Run every ZAP_POLL_INTERVAL_SECONDS by
    server.py; returns how many receipts were published."""
    await settle_polled_mints(now)
    published = 0
    assert settings.nostr_key is not None
    secret = settings.nostr_key.get_secret_value()
    for payment_hash, pr, raw in notes.unpublished_zaps():
        request = json.loads(raw)
        preimage = await _mint_preimage(payment_hash)
        receipt = nostr_module.zap_receipt(request, raw, pr, preimage, secret)
        relays = list(dict.fromkeys(nostr_module.relays_of(request) + settings.nostr_relay_list()))
        accepted = await nostr_module.publish(relays, receipt)
        if not accepted:
            logging.warning(f"zap receipt for {payment_hash} reached no relay of {relays}; will retry")
            continue
        notes.mark_zap_published(payment_hash, receipt["id"])
        published += 1
    return published


def _known_username(username: str) -> bool:
    """LUD-16's reserved default username: `_` isn't user facing - it's
    what any WALLET/directory resolving a *bare-domain* address (no
    visible user part, shown as just `{host}` rather than `_@{host}`)
    queries instead of settings.username, per spec. Accepted alongside
    settings.username (never in place of it) on both well-known aliases
    below - this mint answers identically for either name, since both
    name the same identity.

    Case-insensitive: a Lightning Address local-part is conventionally
    matched that way regardless of how a payer's client happened to
    capitalize it (this mint's own USERNAME config included - an operator
    setting USERNAME=Alice still matches alice/ALICE/Alice alike), the
    same normalization _registered_username_branch applies for a
    registered one."""
    normalized = username.lower()
    # `mint` is always the mint's own payRequest too: LUD-26 has a WALLET
    # find the withdrawLink and fees at mint@<domain> from the domain alone
    return normalized in (settings.username.lower(), "_", "mint")


# a registrable username (router.upsert_registered_username): lowercase-
# only, so a stored username is always already normalized (see that
# function, which lowercases before ever calling this or
# NoteStore.upsert_username) and every lookup site can just lowercase its
# own input to match - short
# enough to stay a reasonable Lightning Address local-part. Deliberately
# excludes anything 64-hex/bech32m would also match - no registered
# username can ever be confused for a k1/comment/p1 value on another
# endpoint.
_USERNAME_PATTERN = re.compile(r"^[a-z0-9_.-]{1,32}$")


def _registered_username_branch(username: str) -> str | None:
    """The cx1 hex registered under `username` (NoteStore.username_branch),
    or None if there is none - or unconditionally None while
    username_registration_enabled is off, the same full-endpoint-off
    convention verify_enabled uses: turning it off reverts this mint to a
    single fixed identity everywhere, not just at POST/DELETE /p/{username}
    itself.
    Case-insensitive (see _known_username) - `username` is lowercased here
    before the lookup, matching how it was stored at registration time."""
    if not settings.username_registration_enabled:
        return None
    return notes.username_branch(username.lower())


def _registrable_username(username: str) -> bool:
    """Whether `username`, as sent, is a LUD-16 username (`a-z0-9-_.` only,
    so `Alice` is refused rather than lowercased) AND not one of this
    mint's own reserved identities (settings.username, `_` and `mint` - see
    _known_username) - a registered username never shadows this mint's own
    fixed identity."""
    return bool(_USERNAME_PATTERN.match(username)) and not _known_username(username)


def _address_name(username: str) -> str:
    """The username a Lightning Address names: lowercased, any `+<tag>`
    dropped (LUD-16), since a tagged payment auto-mints into the untagged
    username's share like any other (LUD-26). `+` is never part of a
    registrable username (_USERNAME_PATTERN), so nothing else can match."""
    return username.lower().split("+", 1)[0]


def _domain(req: Request) -> str:
    """This mint's domain as the request reached it, in LUD-25's canonical
    form (see config.canonical_domain): what certificates and registration
    proofs name, the same string its canonical spend transaction commits
    to."""
    _, host = settings.public_base_url_and_host(str(req.base_url))
    return canonical_domain(host) or host


def _share_on_file(cx1_hex: str) -> tuple[bool, bytes] | None:
    """(legacy, bytes) of the share a username holds. LUD-26's is
    hex(chain_code || P), 65 bytes; one registered before LUD-26 holds the
    superseded hex(x(P) || chain_code), 64 bytes, and keeps auto-minting
    under the old purpose-2 tweak until its owner moves it to a share
    (update_registered_username) - so an address does not stop working the
    day this mint upgrades. None for anything else."""
    data = bytes.fromhex(cx1_hex)
    if len(data) == 65:
        return False, data
    if len(data) == 64:
        return True, data
    return None


def _share_xp(cx1_hex: str) -> bytes | None:
    """x(P) of the share on file: what its proofs verify against."""
    share = _share_on_file(cx1_hex)
    if share is None:
        return None
    legacy, data = share
    return data[:32] if legacy else data[33:]


def _share_note_id(cx1_hex: str, index: int) -> str | None:
    """hex(Q) of note `index` of the share on file (NoteStore._claim_index's
    `derive`): BIP-32 CKDpub from a LUD-26 cx1, or the old purpose-2 tweak
    from one registered before it. None for an index that derives no key."""
    share = _share_on_file(cx1_hex)
    if share is None:
        return None
    legacy, data = share
    try:
        if legacy:
            return derivation.legacy_derive_pubkey(
                data[:32], data[32:], derivation.PURPOSE_LIGHTNING_ADDRESS, index
            ).hex()
        return derivation.derive_note_pubkey(data, index).hex()
    except ValueError:
        return None


def _proves(action: str, domain: str, username: str, cx1: str | None, signer_xp: bytes, sig_hex: str) -> bool:
    """Whether `sig_hex` is a share's ownership proof (see
    signing.verify_register_signature) by `signer_xp`, over `action`'s
    message for `domain`, `username` and, for register and update, `cx1` in
    its canonical lowercase spelling. Gates every registration, update and
    unregistration - there is no proof-free case."""
    return verify_register_signature(signer_xp, sig_hex, action, domain, username, cx1.lower() if cx1 else None)


async def _form(req: Request) -> dict[str, str]:
    """A registration's parameters: the `application/x-www-form-urlencoded`
    body LUD-26 sends them in (so a browser WALLET's POST needs no CORS
    preflight), then the query string."""
    params = dict(parse_qsl((await req.body()).decode(errors="replace")))
    for key, value in req.query_params.items():
        params.setdefault(key, value)
    return params


def _required(params: dict[str, str], name: str) -> str:
    value = params.get(name)
    if value is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, f"Missing {name}.")
    return value


@router.post(
    "/.well-known/lnurlp/{username}", tags=["lnurlcash"], response_model=RegisterUsernameResponse | LnurlErrorResponse
)
async def register_username(req: Request, username: str) -> RegisterUsernameResponse:
    """LUD-26 registration, at the very Lightning Address it claims: form
    body `cx1`, `sig`, optional `npub`. Paying the address then auto-mints
    a fresh note on that share for every payment received (see
    get_pay_callback_for_username, NoteStore.settle_mint) - no per-payment
    WALLET involvement needed.

    `sig` is the share's own key over tagged_hash("LNURLcash/register",
    "<domain>:<username>:<cx1>") (see _proves). A valid POST is answered by
    the first of: the same registration again is a retry, answered as the
    first was (its `pr` while held); a share this mint ever accepted is "cx1
    already used"; a registered or held username is "already registered",
    so a POST never overwrites one - a username moves with
    update_registered_username instead.

    `username` is a LUD-16 username as sent, `a-z0-9-_.` only: `Alice` is
    refused, never lowercased into `alice`.

    `npub`, if given, is this same `username` doubling as a NIP-05 name
    (see get_nip05) - rejected outright while settings.nip05_enabled is
    off, rather than accepted and stored for an endpoint that won't
    resolve it."""
    if not settings.username_registration_enabled:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Not found")
    params = await _form(req)
    cx1, sig, npub = _required(params, "cx1"), _required(params, "sig"), params.get("npub")
    if not _registrable_username(username):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid or reserved username.")
    share = bech32m.decode_cx1(cx1)
    if share is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid cx1.")
    nostr_pubkey_hex: str | None = None
    if npub is not None:
        if not settings.nip05_enabled:
            raise HTTPException(HTTPStatus.BAD_REQUEST, "npub registration (NIP-05) is disabled on this mint.")
        decoded_npub = bech32m.decode_npub(npub)
        if decoded_npub is None:
            raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid npub.")
        nostr_pubkey_hex = decoded_npub.hex()
    if not _proves("register", _domain(req), username, cx1, share[33:], sig):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid ownership signature.")
    # LUD-26 answers a valid POST by the first of: a retry, a used share, a
    # taken username
    registration = notes.registration_of(share.hex())
    if registration is not None and registration[0] == username:
        return RegisterUsernameResponse(pr=registration[1])
    if notes.key_accepted(share[33:].hex()):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "cx1 already used")
    fee_msat = settings.address_fee()
    if not fee_msat:
        try:
            notes.register_username(username, share.hex(), share[33:].hex(), nostr_pubkey_hex)
        except ValueError as exc:
            raise HTTPException(HTTPStatus.BAD_REQUEST, str(exc))
        return RegisterUsernameResponse()
    return await _hold_for_address_fee(req, username, share, nostr_pubkey_hex, fee_msat)


# how long an address fee invoice - and so the hold on its username - lasts:
# a registering WALLET pays at once or not at all, and a held name is
# taken for everyone else meanwhile, so it should not be squattable for
# the backend's default day or week. Matches the settlement poll's window,
# so every hold is polled for its whole life.
_ADDRESS_FEE_EXPIRY_SECONDS = 60 * 60


async def _hold_for_address_fee(
    req: Request, username: str, share: bytes, nostr_pubkey_hex: str | None, fee_msat: int
) -> RegisterUsernameResponse:
    """LUD-26's address fee: answers a valid registration with an invoice
    for `fee_msat` and holds `username` for it (NoteStore.hold_username)
    until it is paid - seen by settle_polled_mints or verify_invoice, or
    paid by melting a note into it (_melt_into_address_fee) - releasing it
    if the invoice expires unpaid. Until then the address is not published
    and nothing auto-mints. A username already taken is refused before an
    invoice exists for it."""
    if notes.username_taken(username):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "already registered")
    funding_source = _funding_source()
    _, host = settings.public_base_url_and_host(str(req.base_url))
    try:
        pr, preimage = await create_invoice(
            fee_msat, funding_source, memo=f"Register {username}@{host}", expiry_secs=_ADDRESS_FEE_EXPIRY_SECONDS
        )
        decoded = bolt11.decode(pr)
    except Exception as exc:
        raise HTTPException(HTTPStatus.INTERNAL_SERVER_ERROR, log_internal_error("Error creating invoice", exc))
    # see _pay_callback: the preimage is discarded, only the hash is kept
    payment_hash = sha256(preimage).hexdigest() if preimage is not None else _created_invoice_payment_hash(pr)
    try:
        notes.hold_username(
            payment_hash,
            pr,
            username,
            share.hex(),
            share[33:].hex(),
            nostr_pubkey_hex,
            fee_msat,
            decoded.expiry_time,
        )
    except ValueError as exc:
        raise HTTPException(HTTPStatus.BAD_REQUEST, str(exc))
    logging.info("HOLD %s for its address fee, %d msat (%s)", username, fee_msat, payment_hash)
    return RegisterUsernameResponse(pr=pr)


async def _address_fee_settled(payment_hash: str) -> bool:
    """Whether the address fee invoice `payment_hash` has been paid -
    checking the funding source live and registering its held username
    (NoteStore.settle_address_fee) the first time payment is observed. Like
    _mint_settled, keeps answering True once paid, for LUD-21 verify."""
    fee = notes.address_fee(payment_hash)
    if fee is None:
        return False
    if fee[4]:
        return True
    funding_source = settings.funding_source()
    if not funding_source.backend:
        return False
    if not await is_invoice_settled(payment_hash, funding_source):
        return False
    settled = notes.settle_address_fee(payment_hash)
    if settled is not None:
        username, registered = settled
        if registered:
            logging.info("REGISTER %s (address fee %d msat, %s)", username, fee[2], payment_hash)
        else:
            logging.warning(
                "address fee %s for %s settled after its hold lapsed and the username was taken:"
                " %d msat kept, nothing registered",
                payment_hash,
                username,
                fee[2],
            )
    return True


@router.put(
    "/.well-known/lnurlp/{username}", tags=["lnurlcash"], response_model=RegisterUsernameResponse | LnurlErrorResponse
)
async def update_registered_username(req: Request, username: str) -> RegisterUsernameResponse:
    """LUD-26 update: moves a registered `username` to a new share without
    ever freeing it. Form body `cx1` (the new share), `sig` by the key on
    file over tagged_hash("LNURLcash/update", "<domain>:<username>:<cx1>"),
    binding the new cx1 so the proof cannot redirect the username anywhere
    else, and `newsig` by the new share over the register digest a POST
    would carry. A free or only held username is "unknown user"; any other
    PUT is answered as the POST carrying its `newsig` would be first, so a
    repeated PUT is a retry (the username is already on the new share,
    whose key is no longer the one `sig` was made by) and a used share is
    "cx1 already used". Auto-mint starts over at the new share's index 0;
    notes already credited to the old share stay there. A username
    registered before LUD-26 moves the same way, `sig` by its old branch
    key."""
    if not settings.username_registration_enabled:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Not found")
    params = await _form(req)
    cx1, sig, newsig = _required(params, "cx1"), _required(params, "sig"), _required(params, "newsig")
    username = username.lower()
    on_file = notes.username_branch(username)
    if on_file is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "unknown user")
    share = bech32m.decode_cx1(cx1)
    if share is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid cx1.")
    domain = _domain(req)
    if not _proves("register", domain, username, cx1, share[33:], newsig):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid ownership signature.")
    if notes.registration_of(share.hex()) == (username, None):
        return RegisterUsernameResponse()
    if notes.key_accepted(share[33:].hex()):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "cx1 already used")
    on_file_xp = _share_xp(on_file)
    if on_file_xp is None or not _proves("update", domain, username, cx1, on_file_xp, sig):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid ownership signature.")
    try:
        notes.update_username(username, share.hex(), share[33:].hex())
    except ValueError as exc:
        raise HTTPException(HTTPStatus.BAD_REQUEST, str(exc))
    return RegisterUsernameResponse()


@router.delete(
    "/.well-known/lnurlp/{username}", tags=["lnurlcash"], response_model=RegisterUsernameResponse | LnurlErrorResponse
)
async def delete_registered_username(req: Request, username: str) -> RegisterUsernameResponse:
    """Frees `username` entirely (NoteStore.delete_username) - it goes back
    to being unclaimed, first-come-first-served for anyone, though its
    share is never registered again. Form body `sig` by the key on file over
    tagged_hash("LNURLcash/unregister", "<domain>:<username>") (see _proves)
    - there is no proof-free case for deleting an address someone else may
    depend on. A free or only held username is "unknown user", without
    checking `sig`, and releases no hold (LUD-26)."""
    if not settings.username_registration_enabled:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Not found")
    params = await _form(req)
    username = username.lower()
    on_file = notes.username_branch(username)
    if on_file is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "unknown user")
    sig = _required(params, "sig")
    on_file_xp = _share_xp(on_file)
    if on_file_xp is None or not _proves("unregister", _domain(req), username, None, on_file_xp, sig):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid ownership signature.")
    notes.delete_username(username)
    return RegisterUsernameResponse()


@router.get("/.well-known/nostr.json", tags=["lnurlcash"], response_model=Nip05Response | LnurlErrorResponse)
def get_nip05(name: str | None = None) -> Nip05Response:
    """NIP-05: a registered username that supplied an npub at POST
    /p/{username} (see upsert_registered_username, NoteStore.nostr_pubkey)
    resolves here as a
    Nostr identifier too, `name@host` naming the same npub a client would
    find on a kind 0 profile's own `nostr` field. Only ever answers the
    one `name` actually asked about - never this mint's whole directory,
    even when `name` is omitted - and echoes it back verbatim as the map's
    key (not lowercased) since a verifying client indexes the response by
    the exact local-part string it queried with, same convention
    get_lnaddress's text/identifier follows. An unregistered name, one
    that never supplied an npub, or no `name` at all all come back as an
    empty map - NIP-05's own "not found", not a 404. The endpoint itself is
    disabled outright (404, not an empty map) while settings.nip05_enabled
    is off - a distinct off switch from username_registration_enabled below
    (see nip05_enabled's own docstring), for an operator who wants this
    mint's NIP-05 resolution gone entirely regardless of registration
    status. Answers (200, empty map) rather than 404 while
    username_registration_enabled itself is off, though: a name registered
    before it was turned off does not leak through here either, the same
    revert-to-fixed-identity convention _registered_username_branch
    follows."""
    if not settings.nip05_enabled:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Not found")
    pubkey_hex = (
        notes.nostr_pubkey(name.lower()) if name is not None and settings.username_registration_enabled else None
    )
    return Nip05Response(names={name: pubkey_hex} if pubkey_hex is not None else {})


async def _mint_pubkey() -> str | None:
    """LUD-25's `mintPubkey`: the key every note's certificate is signed
    with (see signing.mint_pubkey). None while the funding source is
    unconfigured or unreachable."""
    return await mint_pubkey(settings.funding_source())


def _lnurlcash_fees() -> LnurlcashFees:
    return LnurlcashFees(**settings.fees_json())


@router.get(
    "/.well-known/lnurlp/{username}",
    tags=["lnurlcash"],
    response_model=LnurlPayResponse | CheckCx1Response | LnurlErrorResponse,
)
async def get_lnaddress(req: Request, username: str, cx1: str | None = None) -> LnurlPayResponse | CheckCx1Response:
    """LUD-16 Lightning Address payRequest that mints lnurlcash notes,
    carrying LUD-25's `lnurlcash` object: `withdrawLink` (the
    withdrawRequest endpoint, get_withdraw), `mintPubkey` and `fees`. This
    mint's own fixed identity - settings.username, LUD-16's default `_`, and
    always `mint` (LUD-26: a WALLET finds the mint from the domain alone) -
    is the mint payRequest, with `commentAllowed` 64 for the `cp1` naming the
    note to credit (see _pay_callback).

    Also answers for any `username` registered via POST (LUD-26's auto-mint
    - see get_pay_callback_for_username), whose own callback is
    `/p/{username}`. Such a payRequest is an ordinary Lightning Address with
    the same `lnurlcash` object, and no `commentAllowed`, so it is no mint
    payRequest: a payment there auto-mints on the owner's share, and a
    payer's WALLET holding a note on this same mint POSTs the note itself to
    the callback instead of paying an invoice (post_internal_transfer).
    `<username>+<tag>` is the same address (see _address_name). Free, held
    and unrecognized names are "unknown user".

    At the mint's own address, `?cx1=` is LUD-26's check instead (see
    _check_cx1)."""
    username = _address_name(username)
    own = _known_username(username)
    if own and cx1 is not None and settings.username_registration_enabled:
        return _check_cx1(cx1)
    registered = own or _registered_username_branch(username) is not None
    if not registered and settings.username_registration_enabled:
        # held for an address fee (LUD-26): published once it is paid, so
        # a lookup is also what notices a payment the poll no longer asks about
        held = notes.held_address_fee(username)
        registered = held is not None and await _address_fee_settled(held)
        registered = registered and _registered_username_branch(username) is not None
    if not registered:
        raise HTTPException(HTTPStatus.NOT_FOUND, "unknown user")
    base, host = settings.public_base_url_and_host(str(req.base_url))
    metadata = json.dumps(
        [
            ["text/plain", f"Mint an lnurlcash bearer note on {host}"],
            # echoes back whichever name was actually queried (settings.username,
            # `_`, `mint`, or a registered username) - a WALLET that resolved
            # this identity by any of those names should see it confirmed here
            ["text/identifier", f"{username}@{host}"],
        ]
    )
    # a registered (non-fixed-identity) username's callback is its own
    # path, /p/{username} (get_pay_callback_for_username), so which share to
    # auto-mint into is already in the URL, no extra parameter needed
    callback = f"{base}/p/cb" if own else f"{base}/p/{username}"
    # NIP-57: a registered username can be zapped - the note lands on its
    # own share with no comment needed, and the receipt is what tells the
    # zapper it landed. The fixed identity has no share to land on.
    zappable = _zaps_offered() and not own
    return LnurlPayResponse(
        callback=callback,
        minSendable=_min_sendable_msat(),
        maxSendable=settings.max_sendable_msat,
        metadata=metadata,
        # a mint payRequest is one with a comment of at least 64; a
        # registered address mints onto its own share, so it takes none and
        # is no mint payRequest (LUD-26)
        commentAllowed=64 if own else None,
        allowsNostr=True if zappable else None,
        nostrPubkey=settings.nostr_pubkey() if zappable else None,
        lnurlcash=LnurlcashPay(withdrawLink=f"{base}/w", mintPubkey=await _mint_pubkey(), fees=_lnurlcash_fees()),
    )


def _check_cx1(cx1: str) -> CheckCx1Response:
    """LUD-26's check, GET /.well-known/lnurlp/mint?cx1=: the username a
    share is registered or held under (compared decoded: chain code and
    P), else "cx1 already used" if its x(P) was accepted before, else
    "unknown cx1" - so a recovering WALLET finds a share's username from
    its cx1 alone."""
    share = bech32m.decode_cx1(cx1)
    if share is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid cx1.")
    registration = notes.registration_of(share.hex())
    if registration is not None:
        return CheckCx1Response(username=registration[0])
    if notes.key_accepted(share[33:].hex()):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "cx1 already used")
    raise HTTPException(HTTPStatus.BAD_REQUEST, "unknown cx1")


async def _mint_address_response(req: Request, username: str) -> LnurlMintAddressResponse:
    base, host = settings.public_base_url_and_host(str(req.base_url))
    funding_source = settings.funding_source()
    node_alias = node_uri = node_color = mint_pubkey_value = None
    node_uris = None
    node_capacity = node_num_channels = node_num_peers = None
    if funding_source.backend:
        try:
            info = await cached_fetch_node_info(funding_source)
            node_alias = info.alias
            node_uri = info.uri
            node_uris = info.uris or None
            node_color = info.color
            node_capacity = info.capacity
            node_num_channels = info.num_channels
            node_num_peers = info.num_peers
            # same derivation as signing.mint_pubkey - reused directly
            # rather than calling that function, which would fetch_node_info
            # a second time for the exact same round trip. spark advertises
            # its dedicated seed-derived LUD-25 key rather than the node
            # identity: that's the key its notes are actually signed with
            # (see spark._lud25_signing_key), and it derives purely locally,
            # so it costs no extra network round trip either
            if funding_source.backend == "spark":
                from .spark import signing_pubkey_hex

                mint_pubkey_value = signing_pubkey_hex(funding_source)
            else:
                mint_pubkey_value = info.uri.split("@")[0] if info.uri else None
        except Exception as exc:
            logging.warning("mint address: could not reach %s funding source: %s", funding_source.backend, exc)
    return LnurlMintAddressResponse(
        callback=f"{base}/w",
        minWithdrawable=settings.min_mint_msat,
        maxWithdrawable=max_mintable_msat(),
        defaultDescription=f"lnurlcash bearer note on {host}",
        mintPubkey=mint_pubkey_value,
        payLink=f"{base}/.well-known/lnurlp/{username}",
        nodeAlias=node_alias,
        nodeUri=node_uri,
        nodeUris=node_uris,
        nodeColor=node_color,
        nodeCapacity=node_capacity,
        nodeNumChannels=node_num_channels,
        nodeNumPeers=node_num_peers,
        sunsetDate=settings.sunset_date.isoformat() if settings.sunset_date else None,
        outstandingNotesMsat=notes.outstanding_msat(),
    )


@router.get(
    "/.well-known/lnurlw/{username}", tags=["lnurlcash"], response_model=LnurlMintAddressResponse | LnurlErrorResponse
)
async def get_mint_address(req: Request, username: str) -> LnurlMintAddressResponse:
    """Theoretical mint-address alias, the withdraw-side mirror of
    get_lnaddress above - see LnurlMintAddressResponse's own docstring for
    why this is informational only (this mint's node identity/capacity,
    the amount bounds a note can fall into, and `payLink` back to the
    payRequest side), never a functional way to withdraw this mint's own
    funds. Also answers for the reserved bare-domain `_` username and any
    username registered via POST /p/{username}, same as get_lnaddress (see
    _known_username). `payLink` canonicalizes `_`/settings.username to
    settings.username either way - both name the same fixed identity, not
    two different ones to advertise - but echoes back a genuinely
    registered username as-is, since that names a distinct identity."""
    username = _address_name(username)
    if _known_username(username):
        return await _mint_address_response(req, settings.username)
    if _registered_username_branch(username) is not None:
        return await _mint_address_response(req, username)
    raise HTTPException(HTTPStatus.NOT_FOUND, "unknown user")


# how many keys after a registered share's next index a mint `comment` may
# not name: LUD-26's recovery gap limit, so nobody can hide a share's later
# notes by naming its next keys in invoices they never pay
_SHARE_LOOKAHEAD = 20

# the lookahead keys of each registered share, by the cx1 hex on file: the
# next index they were derived from, and their hex(Q)s - rederived only when
# that share's next index moves (see _names_share_key)
_share_keys: dict[str, tuple[int, frozenset[str]]] = {}


def _names_share_key(note_id: str) -> bool:
    """Whether `note_id` is one of the next keys of a registered share,
    which anybody can compute from its public cx1. Named in mint invoices
    nobody pays, they would burn one by one and hide the share's later
    notes from recovery, so LUD-26 refuses them in a mint `comment`."""
    if not settings.username_registration_enabled:
        return False
    found = False
    live = set()
    for cx1_hex, next_index in notes.list_shares():
        cached = _share_keys.get(cx1_hex)
        if cached is None or cached[0] != next_index:
            keys = (_share_note_id(cx1_hex, i) for i in range(next_index, next_index + _SHARE_LOOKAHEAD))
            cached = (next_index, frozenset(key for key in keys if key is not None))
            _share_keys[cx1_hex] = cached
        found = found or note_id in cached[1]
        live.add(cx1_hex)
    for stale in set(_share_keys) - live:
        _share_keys.pop(stale, None)
    return found


def _mint_answer(req: Request, payment_hash: str, pr: str, credit_msat: int) -> LnurlPayActionResponse:
    """A mint invoice's answer: the invoice, the `credit` it quotes and,
    where VERIFY_ENABLED, its LUD-21 `verify` - an unguessable token, never
    the payment hash the payer's wallet (and anyone it shows the invoice
    to) knows (LUD-25). The same for every retry."""
    verify = None
    if settings.verify_enabled:
        base = settings.public_base_url(str(req.base_url))
        verify = f"{base}/verify/{notes.mint_token(payment_hash)}"
    return LnurlPayActionResponse(pr=pr, verify=verify, lnurlcash=LnurlcashCredit(credit=credit_msat))


async def _pay_callback(
    req: Request,
    amount: int,
    comment: str | None,
    nostr: str | None,
    username: str | None,
) -> LnurlPayActionResponse:
    """LUD-06 callback: an invoice for `amount` msat that, once paid,
    credits a note with its quoted `credit` - amount - base_msat -
    floor(amount * ppm / 1e6), exactly (LUD-25's Fees). Shared by
    get_pay_callback (this mint's own fixed identity, `username` None) and
    get_pay_callback_for_username (a cx1-registered Lightning Address,
    already resolved and lowercased by the caller).

    For the fixed identity, `comment` (LUD-12) names the note to credit,
    per LUD-25's Minting: a `cp1<Q>` the WALLET generated, or a bearer
    note's hex `h` (the short form - see spend.decode_note). It is answered
    by its state before an invoice exists for it: a used Q is refused as a
    swap's `p` would be ("already in use", or "pending" while another open
    mint invoice names it), except the same request again - the same Q and
    amount as an open invoice - which is a retry, answered with that
    invoice. One of a registered share's next keys is refused too (see
    _names_share_key). The payment preimage then redeems nothing.

    For a registered username, `comment` is ignored: this mint credits the
    next unused note of that username's share itself, picked when the
    invoice settles (NoteStore.settle_mint, LUD-26's Crediting).

    Mint invoices expire after MINT_INVOICE_EXPIRY_SECONDS: an open one
    holds its Q pending, and an expired one burns it.

    `nostr` (NIP-57) is a zap request, a kind 9734 event as JSON, only
    taken for a registered username on a mint with NOSTR_KEY set (see
    _zaps_offered). Validated per the NIP's Appendix D, then the invoice
    is bound to it by description hash and the request kept for the
    receipt this mint publishes once the invoice settles (see
    publish_zap_receipts)."""
    if settings.sunset_mint:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "This mint is sunsetting - minting is disabled.")
    # LUD-25's floor comes first: it is the one reason a WALLET acts on
    credit_msat = settings.mint_credit_msat(amount)
    if credit_msat < MIN_NOTE_MSAT:
        raise HTTPException(HTTPStatus.BAD_REQUEST, INSUFFICIENT_VALUE)
    if amount < settings.min_sendable_msat:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Amount too low.")
    if amount > settings.max_sendable_msat:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Amount too high.")
    if credit_msat < settings.min_mint_msat:
        raise HTTPException(
            HTTPStatus.BAD_REQUEST, f"Amount too low to mint a note (min {settings.min_mint_msat} msat net of fees)."
        )

    zap_request: str | None = None
    if nostr is not None:
        if not _zaps_offered() or username is None:
            raise HTTPException(HTTPStatus.BAD_REQUEST, "Zaps are not offered for this address.")
        _, problem = nostr_module.validate_zap_request(nostr, amount)
        if problem is not None:
            raise HTTPException(HTTPStatus.BAD_REQUEST, problem)
        zap_request = nostr

    note_id: str | None = None
    if username is None:
        note_id = spend.decode_note(comment) if comment is not None else None
        if note_id is None:
            raise HTTPException(
                HTTPStatus.BAD_REQUEST,
                "Missing or malformed comment: a cp1<Q>, or a bearer note's hex-encoded "
                "32-byte hash, is required to mint.",
            )
        state = await _note_state(note_id)
        if state.kind == "pending":
            open_mint = notes.open_mint(note_id)
            if open_mint is not None and open_mint.requested_msat == amount:
                return _mint_answer(req, open_mint.payment_hash, open_mint.pr, open_mint.credit_msat)
        _fresh(state)
        if _names_share_key(note_id):
            raise HTTPException(
                HTTPStatus.BAD_REQUEST,
                "That key belongs to a registered Lightning Address: mint with a key of your own.",
            )
    funding_source = _funding_source()
    try:
        pr, preimage = await create_invoice(
            amount,
            funding_source,
            description_for_hash=zap_request,
            expiry_secs=MINT_INVOICE_EXPIRY_SECONDS,
        )
    except Exception as exc:
        # exc's own text (backend error bodies, connection info, ...) is
        # never handed back on the wire - see log_internal_error
        raise HTTPException(HTTPStatus.INTERNAL_SERVER_ERROR, log_internal_error("Error creating invoice", exc))
    # lnd/cln generate the preimage themselves and return it, so the hash
    # is sha256(preimage); the spark backend cannot - its SSP generates
    # and holds the preimage (see spark.py's module docstring) - and
    # returns None instead, so there the hash is read straight off the
    # invoice itself. The preimage never becomes a note's spend and is
    # discarded here, per the spec's storing-hashes-not-secrets guidance -
    # only the payment hash and the invoice itself (for LUD-21 verify) are
    # stored. The invoice is for the full `amount` (what the payer pays);
    # the note it produces is credited as quoted.
    payment_hash = sha256(preimage).hexdigest() if preimage is not None else _created_invoice_payment_hash(pr)
    try:
        notes.create_mint(
            payment_hash,
            pr,
            credit_msat,
            note_id,
            zap_request=zap_request,
            username=username,
            requested_msat=amount,
        )
    except ValueError as exc:
        raise HTTPException(HTTPStatus.BAD_REQUEST, str(exc))
    return _mint_answer(req, payment_hash, pr, credit_msat)


def _refuse_k1_at_pay_callback(req: Request) -> None:
    """LUD-26: a spend at a pay callback is only ever an internal transfer's
    POST to a registered Lightning Address - never in a URL."""
    if "k1" in req.query_params:
        raise HTTPException(
            HTTPStatus.BAD_REQUEST, "A k1 is only accepted in an internal transfer: a POST to a Lightning Address."
        )


@router.get("/p/cb", tags=["lnurlcash"], response_model=LnurlPayActionResponse | LnurlErrorResponse)
async def get_pay_callback(
    req: Request, amount: int, comment: str | None = None, nostr: str | None = None
) -> LnurlPayActionResponse:
    """LUD-06 callback for this mint's own fixed identity, the mint
    payRequest (settings.username, `_` and `mint` - see get_lnaddress). See
    _pay_callback for the shared logic (the comment naming the note, the
    quoted credit, LUD-21 verify, NIP-57 zaps - always refused here, since
    zaps need a share for the note to land on, see _zaps_offered)."""
    _refuse_k1_at_pay_callback(req)
    return await _pay_callback(req, amount, comment, nostr, username=None)


@router.post("/p/cb", tags=["lnurlcash"], response_model=LnurlErrorResponse)
async def post_pay_callback() -> InternalTransferResponse:
    """The mint payRequest takes no note: LUD-26 transfers only to a
    registered Lightning Address."""
    raise HTTPException(
        HTTPStatus.BAD_REQUEST, "This is the mint payRequest: an internal transfer goes to a Lightning Address."
    )


@router.get(
    "/p/{username}",
    tags=["lnurlcash"],
    response_model=LnurlPayActionResponse | LnurlErrorResponse,
)
async def get_pay_callback_for_username(
    req: Request,
    username: str,
    amount: int,
    comment: str | None = None,
    nostr: str | None = None,
) -> LnurlPayActionResponse:
    """LUD-06 callback for a cx1-registered Lightning Address
    (get_lnaddress's own callback for a registered `username`, never a
    payer's choice to redirect elsewhere - a request naming a `username`
    nobody registered is "unknown user" exactly like an unknown one anywhere
    else). Declared after GET /p/cb above so an exact match on that literal
    path is always tried first - Starlette resolves routes in registration
    order, and `{username}` would otherwise happily capture the literal
    string "cb" too. See _pay_callback for the shared logic; an internal
    transfer is a POST (post_internal_transfer)."""
    _refuse_k1_at_pay_callback(req)
    username = _address_name(username)
    if _known_username(username):
        return await _pay_callback(req, amount, comment, nostr, username=None)
    if _registered_username_branch(username) is None:
        raise HTTPException(HTTPStatus.NOT_FOUND, "unknown user")
    return await _pay_callback(req, amount, comment, nostr, username=username)


@router.post(
    "/p/{username}",
    tags=["lnurlcash"],
    response_model=InternalTransferResponse | LnurlErrorResponse,
)
async def post_internal_transfer(req: Request, username: str) -> InternalTransferResponse:
    """LUD-26's internal transfer: a WALLET holding a note on this mint pays
    a registered Lightning Address with the note itself, a form-encoded POST
    to its callback carrying `amount` and exactly one `k1`, and neither `p`
    nor `pr` - in the body alone, so the spend stays out of the URL. Handled
    as a rotate whose output this mint picks - verified like any spend,
    answered by its note's state, a retry (the same Q to the same username)
    answered as the first - it burns the note and credits its full value,
    free of fees, to the share's next unused note, which the payer never
    learns. `amount` MUST be the note's full value, msat remainder included,
    within the address's sendable range: a payer splits off the exact
    amount first."""
    params = _body_pairs(await req.body())
    if _params(params, "p") or _params(params, "pr"):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "An internal transfer carries no p and no pr.")
    k1s = _params(params, "k1")
    if len(k1s) != 1:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "An internal transfer spends exactly one k1.")
    amounts = _params(params, "amount")
    if not amounts:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Missing amount.")
    amount = _msat(amounts[0])
    username = _address_name(username)
    if _known_username(username) or _registered_username_branch(username) is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "unknown user")
    if amount < _min_sendable_msat() or amount > settings.max_sendable_msat:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Amount outside what this address accepts.")
    try:
        note_id, state = await _verified_note(k1s[0])
    except _Rejected as exc:
        raise HTTPException(HTTPStatus.BAD_REQUEST, exc.reason)
    # a retry, the same note to the same username, gets its original answer
    burn = notes.find_burn([note_id])
    if burn is not None and burn.to_username == username and burn.outputs[0][1] == amount:
        return InternalTransferResponse()
    value_msat = _outstanding(state)
    if amount != value_msat:
        raise HTTPException(
            HTTPStatus.BAD_REQUEST, f"amount must be the note's full value, {value_msat} msat - split it first."
        )
    try:
        credited = notes.transfer_to_username([note_id], username, amount, _share_note_id)
    except PendingNoteError:
        raise HTTPException(HTTPStatus.BAD_REQUEST, PENDING)
    except ValueError as exc:
        raise HTTPException(HTTPStatus.BAD_REQUEST, str(exc))
    logging.info(f"TRANSFER {note_id} -> {username}: {credited} {amount} msat")
    return InternalTransferResponse()


async def _verify_response(
    payment_hash: str,
    pr: str,
    is_settled: Callable[[str], Awaitable[bool]],
    preimage_of: Callable[[str], Awaitable[str | None]],
) -> LnurlPayVerifyResponse:
    """The shared shape of a LUD-21 verify response: settled first, then
    (only if settled) its preimage - `is_settled`/`preimage_of` are
    _mint_settled/_mint_preimage or _melt_settled/_melt_preimage, whichever
    direction `pr` came from (see verify_invoice, the only caller)."""
    settled = await is_settled(payment_hash)
    preimage = await preimage_of(payment_hash) if settled else None
    return LnurlPayVerifyResponse(settled=settled, preimage=preimage, pr=pr)


@router.get("/verify/{token}", tags=["lnurlcash"], response_model=LnurlPayVerifyResponse | LnurlErrorResponse)
async def verify_invoice(token: str) -> LnurlPayVerifyResponse:
    """LUD-21: reports whether an invoice this mint issued (a mint, via
    /p/cb or a Lightning Address) or paid (a melt, via /w/cb - LUD-25) has
    settled - looked up by the unguessable token handed out with it, never
    by the payment hash, which the payer's wallet and anyone it shows the
    invoice to knows (LUD-25). A mint's verify is served only while
    VERIFY_ENABLED is on; a melt's is LUD-25's own, always on.

    A mint's `preimage`, once settled, redeems nothing - the note's spend is
    the WALLET-held secret behind `comment`, or a share's key - and is
    served for whatever ordinary proof-of-payment use a wallet with no node
    of its own has for it, fetched live from the funding source rather than
    cached (see _mint_preimage).

    A melt's answers `settled: false` while its payment is in flight,
    `settled: true` with that outgoing payment's preimage once its note is
    burned (see _melt_preimage) - since a BOLT-11 `pr` commits to
    payment_hash = sha256(preimage), anyone holding both can confirm the
    melt without trusting this mint's word for it - and "Not found" once its
    payment failed and the note was restored: the token was revoked then,
    and a WALLET looks the note up to see it outstanding again. A melt into
    this mint's own address fee invoice is settled at once."""
    found = notes.verify_token(token)
    if found is None:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Not found")
    payment_hash, kind = found
    if kind == "mint":
        pr = notes.mint_pr(payment_hash)
        if pr is None or not settings.verify_enabled:
            raise HTTPException(HTTPStatus.NOT_FOUND, "Not found")
        return await _verify_response(payment_hash, pr, _mint_settled, _mint_preimage)
    if kind == "address_fee":
        fee = notes.address_fee(payment_hash)
        if fee is None:
            raise HTTPException(HTTPStatus.NOT_FOUND, "Not found")
        # an address fee's preimage is mere proof of payment: it redeems nothing
        return await _verify_response(payment_hash, fee[0], _address_fee_settled, _mint_preimage)
    pr = notes.melt_pr(payment_hash)
    if pr is None:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Not found")
    settled = await _melt_settled(payment_hash)
    # neither settled nor holding its note: the payment failed and the note
    # is outstanding again (LUD-25)
    if not settled and not notes.melt_pending(payment_hash):
        raise HTTPException(HTTPStatus.NOT_FOUND, "Not found")
    preimage = await _melt_preimage(payment_hash) if settled else None
    return LnurlPayVerifyResponse(settled=settled, preimage=preimage, pr=pr)


# why a note can't be described or minted right now: LUD-25 makes certifying
# every outstanding note a MUST, so a note this mint can't certify is never
# described, nor minted by a swap
_CERTIFICATES_UNAVAILABLE = "Notes cannot be certified right now - try again later."


async def _certificate(note_id_hex: str, amount_msat: int, domain: str) -> str:
    """This mint's Offline-verification certificate for a note, `cs1<...>`
    over (domain, Q, amount, t), signed at this mint's own clock's now
    (LUD-25). Raises if signing isn't available right now (see sign_note)."""
    signed = await sign_note(note_id_hex, domain, amount_msat, settings.funding_source())
    if signed is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, _CERTIFICATES_UNAVAILABLE)
    signature, t = signed
    return bech32m.encode_cs1(amount_msat, signature, t)


def _body_pairs(body: bytes) -> list[tuple[str, str]]:
    """An application/x-www-form-urlencoded body as ordered pairs: `k1`, `p`
    and `amount` repeat in a swap, and only their order among themselves
    matters (LUD-25)."""
    return parse_qsl(body.decode(errors="replace"), keep_blank_values=True)


def _params(pairs: list[tuple[str, str]], name: str) -> list[str]:
    """Every value of a repeated parameter, in order."""
    return [value for key, value in pairs if key == name]


_MSAT = re.compile(r"^[0-9]{1,18}$")


def _msat(value: str) -> int:
    """A positive whole number of millisatoshis, as LUD-25 requires of every
    swap `amount`."""
    if not _MSAT.match(value) or int(value) < 1:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "amount must be a positive whole number of msat.")
    return int(value)


@router.get("/w", tags=["lnurlcash"], response_model=LnurlWithdrawResponse | LnurlErrorResponse)
async def get_withdraw(
    req: Request,
    k1: str | None = None,
    p: str | None = None,
) -> LnurlWithdrawResponse:
    """LUD-03 withdrawRequest for a note. Purely informational: it never
    burns or alters the note (which is what makes it safe for any wallet to
    inspect a note's value without consuming it), so the mutating callback
    below lives on a distinct URL, as the spec requires. A note URL's own
    `amount` and `c` ride along and are ignored here.

    Exactly one of `k1`/`p` must be given. With `k1` - a `ck1`, a `cw1`, or
    a bearer note's hex preimage - the spend is verified in full against
    its note first (see _verified_note), per LUD-25, so a WALLET checking a
    received note learns whether its spend actually opens it; a script
    path's own failure reason (a timelock not yet due, ...) is passed on.
    The response's `k1` MUST echo the literal value it was queried with.

    `p` (LUD-25's "Looking up a note without exposing it") is the note's
    `cp1`, or a bearer note's hex `h`, accepted here in place of `k1` and
    ONLY here, never at /w/cb. The response then omits `k1`.

    Every Q is answered by its state (LUD-25): a Q this mint never credited
    is "unknown note"; an outstanding note is worth its value, with a `cs1`
    certificate `c` under `lnurlcash`; a burned or pending note is worth 0
    with no certificate - never advertised as withdrawable, yet still a
    note, which a LUD-26 recovery scan counts as a used index.
    `minWithdrawable` is the value rounded down to whole satoshis (see
    melt_bounds), and `payLink` (LUD-19) the mint payRequest."""
    if (k1 is None) == (p is None):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Specify exactly one of k1 or p.")
    if k1 is not None:
        try:
            note_id, state = await _verified_note(k1)
        except _Rejected as exc:
            raise HTTPException(HTTPStatus.BAD_REQUEST, exc.reason)
    else:
        assert p is not None
        ref = spend.decode_note(p)
        if ref is None:
            raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid p.")
        note_id, state = ref, await _note_state(ref)
    if state.kind == "unknown":
        raise HTTPException(HTTPStatus.BAD_REQUEST, UNKNOWN_NOTE)
    signer = await _mint_pubkey()
    if signer is None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, _CERTIFICATES_UNAVAILABLE)
    value_msat, c = 0, None
    if state.kind == "outstanding":
        value_msat = state.amount_msat
        c = await _certificate(note_id, value_msat, _domain(req))
    low, high = melt_bounds(value_msat)
    # built from settings, not req.url_for (which is Host-header-derived,
    # spoofable via a plain Host header even behind a proxy)
    base, host = settings.public_base_url_and_host(str(req.base_url))
    return LnurlWithdrawResponse(
        callback=f"{base}/w/cb",
        k1=k1,
        minWithdrawable=low,
        maxWithdrawable=high,
        defaultDescription=f"lnurlcash bearer note on {host}",
        payLink=f"{base}/.well-known/lnurlp/mint",
        lnurlcash=LnurlcashNote(mintPubkey=signer, fees=_lnurlcash_fees(), c=c),
    )


def _melt_answer(req: Request, pr: str, token: str) -> WithdrawSuccessResponse:
    """A melt's OK: the `pr` it pays and its LUD-21 `verify`, what it
    answered first and every retry since (LUD-25)."""
    base = settings.public_base_url(str(req.base_url))
    return WithdrawSuccessResponse(pr=pr, verify=f"{base}/verify/{token}")


def _melt_into_address_fee(
    req: Request, note_ids: list[str], pr: str, payment_hash: str, invoice_msat: int | None, value_msat: int
) -> WithdrawSuccessResponse:
    """A melt into this mint's own address fee invoice: the notes are burned
    and the held username registered in one transaction
    (NoteStore.pay_address_fee_with_notes), with nothing to route - so,
    unlike a melt paid out over Lightning, the outcome is certain before
    anything burns. The fee invoice must be within the note's melt bounds
    (this mint keeps what it leaves of the value, as any melt does). One no
    longer payable (paid, expired, or its username taken meanwhile) is
    refused, burning nothing. Its answer is a melt's, `verify` included."""
    low, high = melt_bounds(value_msat)
    if invoice_msat is None or not low <= invoice_msat <= high:
        raise HTTPException(HTTPStatus.BAD_REQUEST, _melt_amount_reason(value_msat))
    try:
        username, token = notes.pay_address_fee_with_notes(note_ids, payment_hash, invoice_msat)
    except PendingNoteError:
        raise HTTPException(HTTPStatus.BAD_REQUEST, PENDING)
    except ValueError as exc:
        raise HTTPException(HTTPStatus.BAD_REQUEST, str(exc))
    logging.info(
        "REGISTER %s (address fee %d msat paid with %d note(s), %s)",
        username,
        invoice_msat,
        len(note_ids),
        payment_hash,
    )
    return _melt_answer(req, pr, token)


@router.get("/w/cb", tags=["lnurlcash"], response_model=WithdrawSuccessResponse | LnurlErrorResponse)
async def get_withdraw_callback(req: Request, background_tasks: BackgroundTasks) -> WithdrawSuccessResponse:
    """A melt, plain LUD-03: exactly one `k1` and a `pr`. A swap sent by GET
    (no `pr`) is refused, its spends already in the URL - a swap is a POST
    (post_withdraw_callback).

    `pr` may be for any amount from the note's value rounded down to whole
    satoshis up to its value (melt_bounds), or amountless, which is paid
    the note's value; the whole note is burned, and this mint keeps what
    the `pr` leaves (luds b071263). The note is reserved
    (NoteStore.mark_pending) and the reply goes out at once per LUD-03 step
    6; `_melt_pay` pays `pr` in the background and only then burns or
    restores it (see its own docstring). The OK carries LUD-21's `verify`,
    and a retry - the same note into the same `pr` while that melt stands,
    in flight or settled - gets the same answer. Once a melt failed and
    restored its note, the same note may be melted into the same `pr` again,
    with a new `verify`.

    A `pr` this same mint issued is refused (a mint invoice, which would
    route a payment back to itself), except its own address fee invoice,
    settled right here (see _melt_into_address_fee); so is a `pr` another
    melt is paying or paid (NoteStore.mark_pending): the funding source
    dedupes by payment hash, so it would burn the note without moving
    funds."""
    pairs = parse_qsl(req.url.query, keep_blank_values=True)
    prs = _params(pairs, "pr")
    if not prs:
        raise HTTPException(
            HTTPStatus.BAD_REQUEST, "A swap is a POST with its parameters in the body; a GET is a melt and needs pr."
        )
    k1s = _params(pairs, "k1")
    if len(k1s) != 1:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "A melt spends exactly one k1 - merge first.")
    pr = prs[0]
    try:
        note_id, state = await _verified_note(k1s[0])
    except _Rejected as exc:
        raise HTTPException(HTTPStatus.BAD_REQUEST, exc.reason)
    # a retried melt, the same note into the same invoice, gets its original
    # answer while that melt stands: pending or settled (LUD-25)
    token = notes.accepted_melt(note_id, pr)
    if token is not None:
        return _melt_answer(req, pr, token)
    value_msat = _outstanding(state)

    try:
        decoded = bolt11.decode(pr)
    except Exception as exc:
        raise HTTPException(HTTPStatus.BAD_REQUEST, f"Invalid invoice: {exc!s}")
    if not decoded.has_payment_hash:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid invoice: no payment hash.")
    # this mint's own address fee invoice (LUD-26 lets a WALLET melt a note
    # it holds into it): settled right here, nothing is routed
    fee = notes.address_fee(decoded.payment_hash)
    if fee is not None and fee[0].lower() == pr.strip().lower():
        return _melt_into_address_fee(req, [note_id], pr, decoded.payment_hash, decoded.amount_msat, value_msat)
    low, high = melt_bounds(value_msat)
    if decoded.amount_msat is not None and not low <= decoded.amount_msat <= high:
        raise HTTPException(HTTPStatus.BAD_REQUEST, _melt_amount_reason(value_msat))
    # `pr` is itself an invoice this same mint issued (a mint invoice,
    # pending or settled, or an address fee's that is not this one) -
    # rejected outright rather than paid: paying it over Lightning would
    # just be the funding source routing a payment back to itself, which
    # real nodes handle inconsistently. A cheap local lookup, so checked
    # synchronously, unlike the payment below.
    if notes.mint_pr(decoded.payment_hash) is not None or fee is not None:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "Cannot melt into an invoice this mint issued itself.")

    funding_source = _funding_source()
    try:
        notes.mark_pending([note_id], decoded.payment_hash)
    except PendingNoteError:
        raise HTTPException(HTTPStatus.BAD_REQUEST, PENDING)
    except ValueError as exc:
        # the note lost a race with a concurrent request before it could be
        # reserved, or the invoice is another melt's (InvoiceUsedError)
        raise HTTPException(HTTPStatus.BAD_REQUEST, str(exc))

    # registered the moment the reservation lands - BEFORE the response goes
    # out and the background task starts - so the monitor's periodic
    # reconcile never mistakes this live, in-process attempt for a leftover
    # and restores the note out from under a payment that simply hasn't
    # reached the funding source yet (see _in_flight_melts). _melt_pay drops
    # the registration when done.
    _track_melt_start(decoded.payment_hash)
    try:
        token = notes.record_melt(decoded.payment_hash, pr, note_id)
        # an amountless pr is paid the note's value (LUD-25)
        paid_msat = decoded.amount_msat if decoded.amount_msat is not None else value_msat
        # per LUD-03 step 6, SERVICE replies {"status": "OK"} here and only
        # then attempts the payment asynchronously - _melt_pay runs as a
        # background task after this response has already gone out, so it
        # has no way left to report a failure back to the wallet (see its
        # docstring); the wallet follows it with `verify`
        background_tasks.add_task(_melt_pay, [note_id], pr, decoded, funding_source, paid_msat, value_msat)
    except Exception:
        # never scheduled - drop the registration again so the periodic
        # reconcile can still pick the stranded pending note up
        _track_melt_end(decoded.payment_hash)
        raise
    return _melt_answer(req, pr, token)


@router.post("/w/cb", tags=["lnurlcash"], response_model=WithdrawSuccessResponse | LnurlErrorResponse)
async def post_withdraw_callback(req: Request) -> WithdrawSuccessResponse:
    """LUD-25's swap, a form-encoded POST so its spends stay out of the URL:
    every `k1` is burned and a note minted at every `p`, each `p` but the
    last worth its `amount`, in order, and the last the rest - one fewer
    `amount` than `p`. With as many `p` as `k1` it is a rotate, with fewer a
    merge, with more a split. Swaps are free (luds 9f2f8b5): value already
    inside this mint pays nothing more. Answers `"c": [cs1, ...]`, a
    certificate per `p`, in the order of the request.

    The rules LUD-25 sets: at least one `k1` and one `p`, each `amount` a
    positive whole number of msat; two spends opening the same Q, or two
    `p` that are the same Q (compared decoded, never as raw strings), are
    refused; every spend must verify and hold value (answered by its state
    otherwise: "unknown note", "pending", "already in use"), and every `p`
    must be unknown ("pending" or "already in use" otherwise); the last `p`
    must be worth at least 1000 msat ("insufficient value"). If any of it
    fails, nothing is burned or minted. More `k1` or `p` than
    settings.max_k1s is "too many k1" / "too many p". A retry - the same set
    of notes into the same `p` and `amount` in the same order - gets its
    original answer, certificates re-signed. A POST carrying `pr` (a melt)
    is refused, and while SUNSET_MINT is on so is a split, which grows the
    number of outstanding notes as minting does."""
    pairs = _body_pairs(await req.body())
    if _params(pairs, "pr"):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "A melt is a GET; a POST is a swap and carries no pr.")
    k1s, ps = _params(pairs, "k1"), _params(pairs, "p")
    if not k1s:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "missing k1")
    if not ps:
        raise HTTPException(HTTPStatus.BAD_REQUEST, "missing p")
    if len(k1s) > settings.max_k1s:
        raise HTTPException(HTTPStatus.BAD_REQUEST, TOO_MANY_K1)
    if len(ps) > settings.max_k1s:
        raise HTTPException(HTTPStatus.BAD_REQUEST, TOO_MANY_P)
    amounts = [_msat(value) for value in _params(pairs, "amount")]
    if len(amounts) + 1 != len(ps):
        raise HTTPException(
            HTTPStatus.BAD_REQUEST,
            f"a swap carries one fewer amount than p: {len(ps)} p, {len(amounts)} amount",
        )
    if settings.sunset_mint and len(ps) > len(k1s):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "This mint is sunsetting - splitting is disabled.")
    # outputs are validated before any note is touched, compared as Q: a
    # cp1 and its hex h are one note
    output_ids: list[str] = []
    for value in ps:
        output_id = spend.decode_note(value)
        if output_id is None:
            raise HTTPException(HTTPStatus.BAD_REQUEST, "Invalid p.")
        output_ids.append(output_id)
    if len(set(output_ids)) != len(output_ids):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "two p are the same note")

    # every spend must open its note, or nothing happens
    verified: list[tuple[str, NoteState]] = []
    for k1 in k1s:
        try:
            verified.append(await _verified_note(k1))
        except _Rejected as exc:
            raise HTTPException(HTTPStatus.BAD_REQUEST, exc.reason)
    note_ids = [note_id for note_id, _ in verified]
    # compared as Q, never as raw k1s: a hex preimage and its cw1, or a ck1
    # and a cw1 of a key with a script tree, are one note
    if len(set(note_ids)) != len(note_ids):
        raise HTTPException(HTTPStatus.BAD_REQUEST, "the same note is spent twice")

    domain = _domain(req)
    # a retry, the same notes into the same p and amounts in the same
    # order, gets its original answer (LUD-25)
    burn = notes.find_burn(note_ids)
    if (
        burn is not None
        and burn.to_username is None
        and [output_id for output_id, _ in burn.outputs] == output_ids
        and [amount for _, amount in burn.outputs[:-1]] == amounts
    ):
        return WithdrawSuccessResponse(
            c=[await _certificate(output_id, amount, domain) for output_id, amount in burn.outputs]
        )
    value_in = sum(_outstanding(state) for _, state in verified)
    for output_id in output_ids:
        _fresh(await _note_state(output_id))
    rest = value_in - sum(amounts)
    if rest < MIN_NOTE_MSAT:
        raise HTTPException(HTTPStatus.BAD_REQUEST, INSUFFICIENT_VALUE)
    outputs = list(zip(output_ids, amounts + [rest]))
    # certified first: a note that can't be certified is never minted
    certificates = [await _certificate(output_id, amount, domain) for output_id, amount in outputs]
    try:
        notes.swap(note_ids, outputs)
    except OutputCollisionError as exc:
        raise HTTPException(HTTPStatus.BAD_REQUEST, str(exc))
    except PendingNoteError:
        raise HTTPException(HTTPStatus.BAD_REQUEST, PENDING)
    except ValueError as exc:
        # a note resolved fine above but lost a race with a concurrent
        # request before it could be burned
        raise HTTPException(HTTPStatus.BAD_REQUEST, str(exc))
    return WithdrawSuccessResponse(c=certificates)
