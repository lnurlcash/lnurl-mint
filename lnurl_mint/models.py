from typing import Literal

from pydantic import BaseModel


class LnurlcashFees(BaseModel):
    """LUD-25's `lnurlcash.fees`: a mint of `amount` msat credits amount -
    base_msat - floor(amount * ppm / 1e6). The same on the mint payRequest,
    every Lightning Address and every note's withdrawRequest."""

    base_msat: int
    ppm: int


class LnurlcashPay(BaseModel):
    """LUD-25's `lnurlcash` object on a payRequest (luds 3751008): every
    field LUD-25 and LUD-26 add to another LUD's response lives in it.
    `withdrawLink` is the raw (LUD-17) URL of this mint's withdrawRequest
    endpoint; `mintPubkey` the key every note's certificate is signed with,
    omitted only while the funding source is unreachable."""

    withdrawLink: str
    mintPubkey: str | None = None
    fees: LnurlcashFees


class LnurlPayResponse(BaseModel):
    """LUD-06 payRequest, extended with LUD-25's `lnurlcash` object (see
    LnurlcashPay). A payRequest with `lnurlcash` and a `commentAllowed` of at
    least 64 is a mint payRequest.

    `commentAllowed` (LUD-12) advertises room for LUD-25's comment
    protection: a WALLET attaches `comment=hex(sha256(secret))`, a bare
    hex-encoded 32-byte hash, to close the preimage-propagation race a
    minted note's k1 would otherwise be exposed to (see
    router.get_pay_callback) - 64 hex chars, exactly what's advertised
    here. `comment` is mandatory on the fixed identity's callback, which
    has no other key to mint under (missing or malformed rejects the mint
    outright), unlike LUD-12's own optional/free-text default use. A
    cx1-registered username omits it entirely: a payment there always
    auto-mints on the owner's own branch, so there is no output for a
    payer to name (and this mint never stores or relays a free-text
    message) - see router._pay_callback.

    `allowsNostr`/`nostrPubkey` (NIP-57) are present only on a registered
    username's payRequest of a mint with NOSTR_KEY set: the callback then
    takes a zap request, and the key is what signs the receipt."""

    tag: Literal["payRequest"] = "payRequest"
    callback: str
    minSendable: int
    maxSendable: int
    metadata: str
    commentAllowed: int | None = 64
    lnurlcash: LnurlcashPay
    allowsNostr: bool | None = None
    nostrPubkey: str | None = None


class LnurlcashCredit(BaseModel):
    """LUD-25's quote on a mint invoice: what the note will be worth once
    the invoice is paid, in msat - exactly what this mint credits."""

    credit: int


class LnurlPayActionResponse(BaseModel):
    """LUD-06 callback response - paying `pr` mints a bearer note under the
    WALLET-held secret behind the mandatory `comment` (see
    router.get_pay_callback), not the payment preimage.

    `verify` (LUD-21, optional) lets a wallet with no node of its own poll
    settlement status - omitted unless VERIFY_ENABLED is set.

    `disposable` (LUD-11) tells a WALLET whether the payRequest LNURL/
    lightning address itself (not this one invoice) is meant to be kept
    around and reused - always `false` here: the LUD-16 address is this
    mint's permanent, repeatable way to mint a fresh note, not a
    one-shot link that stops working after this payment. Per LUD-11, a
    WALLET that doesn't recognize this field at all is required to treat
    a link as disposable by default and may discard it - `false` must be
    sent explicitly, omitting it would silently undo that."""

    pr: str
    routes: list = []
    verify: str | None = None
    disposable: bool = False
    lnurlcash: LnurlcashCredit


class LnurlPayVerifyResponse(BaseModel):
    """LUD-21: settlement status for an invoice minted via `/p/cb`.

    `preimage`, once settled, IS the freshly minted bearer note's spend
    secret (see LUD-25's Minting a bearer note from a payRequest) - unlike
    a plain LUD-21 proof-of-payment, a wallet with no node of its own needs
    it to claim and immediately rotate the note: this mint's own node is a
    permanent prior holder of a freshly minted note's secret (it generated
    that preimage to fund the invoice in the first place - the one case
    where LUD-25's WALLET-generates-the-secret rule can't apply, since the
    secret has to come from the payment itself), so deferring the rotate
    leaves that exposure window open regardless of how promptly
    settlement was checked. `status`/`settled`/`pr` otherwise behave
    exactly per LUD-21."""

    status: Literal["OK"] = "OK"
    settled: bool
    preimage: str | None = None
    pr: str


class LnurlcashNote(BaseModel):
    """LUD-25's `lnurlcash` object on a note's withdrawRequest: carrying it
    is what makes a withdrawRequest a note rather than a plain LUD-03
    voucher. `c` is the note's `cs1` certificate, present while it is
    outstanding - a pending or burned note gets none."""

    mintPubkey: str
    fees: LnurlcashFees
    c: str | None = None


class LnurlWithdrawResponse(BaseModel):
    """LUD-03 withdrawRequest for a single bearer note - maxWithdrawable is
    the note's value (0 once burned or pending) and minWithdrawable that
    value rounded down to whole satoshis, so a wallet invoicing only in
    whole sats can still melt a note with a msat remainder (luds b071263).
    This GET is informational and never burns anything.

    `k1` is optional (unlike plain LUD-03) to support LUD-25's "Checking a
    note without exposing it": when the note was looked up by `p` rather
    than `k1` (router.get_withdraw), there is no raw secret to echo back -
    the field is omitted from the response entirely (see
    LnurlErrorResponseHandler's response_model_exclude_none) rather than
    sent as null, exactly the shape the spec says to use.

    `payLink` (LUD-19) is the mint payRequest, which LUD-25 requires."""

    tag: Literal["withdrawRequest"] = "withdrawRequest"
    callback: str
    k1: str | None = None
    minWithdrawable: int
    maxWithdrawable: int
    defaultDescription: str = ""
    payLink: str
    lnurlcash: LnurlcashNote


class LnurlMintAddressResponse(BaseModel):
    """Theoretical companion to LUD-16 lnaddress (get_lnaddress): advertised
    at .well-known/lnurlw/{username}, this is the withdraw-side mirror of
    the mint's payRequest identity, completing the loop that
    LnurlPayResponse.withdrawLink starts. There's no k1 and no real balance
    behind `{username}` to draw from - this mint only ever custodies bearer
    notes, never per-user accounts (see README) - so unlike `/w`, this is
    purely informational: this mint's own node identity/capacity (see
    node.NodeInfo) plus the amount bounds a freshly minted note can fall
    into, and `payLink` (this mint's own LUD-16 address) so a wallet that
    resolves mint@host on its withdraw side still finds its way back to
    actually minting a note. `callback` points at the real `/w` withdraw
    endpoint for symmetry with LUD-03's shape, but with no k1 to append a
    wallet gets nothing more than "Unknown note" there - never a way to
    draw on this mint's own funds."""

    tag: Literal["withdrawRequest"] = "withdrawRequest"
    callback: str
    k1: str | None = None
    minWithdrawable: int
    maxWithdrawable: int
    defaultDescription: str = ""
    mintPubkey: str | None = None
    payLink: str
    nodeAlias: str | None = None
    nodeUri: str | None = None
    # every address this node advertises, each already "node_key@host:port"
    # (see node.NodeInfo.uris, == [nodeUri] in the common single-address
    # case) - a node behind Tor as well as clearnet, for instance, has more
    # than one, and nodeUri alone only ever carried the first. None (not an
    # empty list) when there's no funding source or nothing announced,
    # consistent with every other optional field here (see
    # LnurlErrorResponseHandler's response_model_exclude_none).
    nodeUris: list[str] | None = None
    nodeColor: str | None = None
    nodeCapacity: int | None = None  # msat - see node.NodeInfo.capacity
    # same channel/peer counts NODE_SECTION already shows on the one-pager
    # frontend (see frontend._node_section) - included here too so a wallet
    # discovering this endpoint gets the same picture without scraping HTML
    nodeNumChannels: int | None = None
    nodeNumPeers: int | None = None
    # advance warning of a planned shutdown (config.py's SUNSET_DATE),
    # ISO-8601 (e.g. "2026-12-31") - None whenever it's unset, same as
    # every other optional field here. Independent of sunset_mint (which
    # actually stops minting): the whole point is to let a wallet warn its
    # user *before* that happens, not just report it once it already has.
    sunsetDate: str | None = None
    # this mint's total outstanding liability, msat (see
    # NoteStore.outstanding_msat) - the combined value of every bearer note
    # it has issued and never burned. Unlike the node fields above, always
    # present: it's a fact about this mint's own database, not the funding
    # source, so it's reported even when that's unreachable or unconfigured.
    outstandingNotesMsat: int = 0


class WithdrawSuccessResponse(BaseModel):
    """LUD-03 success response, extended per LUD-25: a melt's carries the
    `pr` it pays and LUD-21's `verify`, the same on every retry; a swap's
    carries `c`, this mint's Offline-verification certificate for every
    `p`, in the order of the request (see router.post_withdraw_callback).
    None fields are excluded on the wire."""

    status: Literal["OK"] = "OK"
    c: list[str] | None = None
    pr: str | None = None
    verify: str | None = None


class CheckCx1Response(BaseModel):
    """LUD-26's check (GET /.well-known/lnurlp/mint?cx1=): the username a
    share is registered or held under."""

    status: Literal["OK"] = "OK"
    username: str


class RegisterUsernameResponse(BaseModel):
    """LUD-26's Lightning Address registration (router's POST/PUT/DELETE
    /.well-known/lnurlp/{username}) - registers, moves or frees `username`
    for a share's cx1, always proven by a share's own key (see
    router.register_username). A bare success marker; the error case is the
    ordinary {"status": "ERROR", "reason": ...} every other endpoint here
    uses.

    `pr` is LUD-26's address fee invoice, only on a registration while
    ADDRESS_FEE_MSAT is set: the username is held until it is paid."""

    status: Literal["OK"] = "OK"
    pr: str | None = None


class InternalTransferResponse(BaseModel):
    """LUD-26's internal transfer (router.post_internal_transfer, a POST to
    a Lightning Address's callback): the note was burned and its full value
    credited to the payee's share. A bare success marker - the payer learns nothing of the note it
    landed on."""

    status: Literal["OK"] = "OK"


class LnurlErrorResponse(BaseModel):
    """LUD-01's universal error shape: every LNURL endpoint here always
    replies HTTP 200, success or failure alike (see
    error_handler.LnurlErrorResponseHandler) - `reason` carries a
    human-readable explanation, never machine-parsed detail. Declared purely
    so the OpenAPI schema can document this as a second possible 200 body
    alongside each endpoint's own success model, instead of the framework's
    default (and, here, never actually reachable) 422 Validation Error."""

    status: Literal["ERROR"] = "ERROR"
    reason: str


class Nip05Response(BaseModel):
    """NIP-05's `.well-known/nostr.json` shape (router.get_nip05): a
    registered username that also supplied an npub at POST /p/{username}
    resolves here as a Nostr identifier (`name@host`), same as any other
    NIP-05 server. `names` maps back only the one name that was actually
    queried - and only if it has an npub on file - never this mint's
    whole directory; an unregistered or npub-less name just comes back
    empty, NIP-05's own "not found", not a 404."""

    names: dict[str, str]
