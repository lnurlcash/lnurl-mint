# LNURLmint - A lightning cash implementation

A lightning backend implementing **lnurlcash** ([LUD-25](../luds/25.md)),
Lightning bearer assets on top of plain [LUD-03](../luds/03.md)
`withdrawRequest` and [LUD-06](../luds/06.md) `payRequest`. A stripped-down
sibling of [lnurl_server](../lnurl_server); nothing but the mint.

A note is a taproot output key `Q` this mint has credited with value; its
bearer secret is a spend of `Q` - a `ck1` (key path), a `cw1` (script path),
or for a plain bearer note just its 64-hex preimage. It is minted by paying a
LUD-06 invoice with the note's `cp1<Q>` (or bearer hash) as comment,
circulates offline as `lnurlw://<host>/w?k1=<spend>`, and can be rotated,
split, merged, or melted back to a BOLT-11 payment. Every spend is verified
by Bitcoin Core's own script interpreter, via
[lnurlcash-kernel](../lnurlcashkernel). Redeem one with [lnurl-wallet](https://github.com/dni/lnurl-wallet),
a reference wallet implementation (hosted at
[wallet.lnurlcash.com](https://wallet.lnurlcash.com)).

## Upgrading to LUD-25/26 as of luds b071263

This release follows lnurl/luds `b071263` (graded against
lnurlcash-conformance 0.19.0, like lnurl-mint-rust). Nothing in the database
needs migrating by hand: on start a `verify_tokens` table and two columns
(`burns.outputs`, `mints.requested_msat`) are added. It is a clean break for
wallets: one on an older lnurlcash-core or `@lnurlcash/kit` cannot mint, swap
or verify notes here. Notes themselves survive: every outstanding note keeps
its value and its spend.

What breaks for people's wallets:

- **One `lnurlcash` object.** `withdrawLink`, `mintPubkey` and `fees` move
  from the top of the mint payRequest (and every Lightning Address) into
  `lnurlcash`; `mintPubkey`, `fees` and the certificate `c` likewise on a
  note's withdrawRequest. The `Mint fees:` metadata token is gone: fees are
  `lnurlcash.fees = {"base_msat", "ppm"}`, the same everywhere.
- **A mint invoice quotes its credit** (`lnurlcash.credit`), in whole msat:
  `amount - base - floor(amount * ppm / 1e6)`, no longer rounded to sats. One
  that would credit under 1000 msat is refused `insufficient value`. Asking
  again for the same note at the same amount returns the same invoice; at
  another amount, `pending`. Mint invoices expire after an hour.
- **Swaps are one form POST** to `/w/cb`: every `k1`, a `p` per new note and
  one fewer `amount` than `p` (the last `p` gets the rest). They are free:
  the old split fee (`BASE_FEE_MSAT` off the change) and the merge refund are
  gone. `p1`, `p2` and `c2` are gone; the answer is `"c": [cs1, ...]`, one per
  `p`. A GET without `pr` (an old rotate, split or merge) is refused. A melt
  stays a GET.
- **Melts** accept a `pr` from the value rounded down to whole sats up to the
  value, or an amountless one (paid the value); the mint keeps the msat
  remainder. Every melt answers `pr` and `verify`, whatever
  `VERIFY_ENABLED` says. After a melt fails, the same note may be melted into
  the same `pr` again, with a new `verify`.
- **Certificates are timed** `cs1`s (69 bytes, signed at `t`). Old
  certificates are not read: a holder re-fetches with the informational GET.
  Every outstanding note is certified - without a reachable funding source,
  `/w` refuses to describe a note rather than describe it uncertified.
- **Note states.** A burned or pending note answers the informational GET
  worth 0 with no certificate; a note named by an open mint invoice is
  pending, and by an expired one burned. A note never credited is exactly
  `unknown note`. `/verify/` URLs are random tokens: a saved
  `/verify/<payment_hash>` link answers `Not found`.
- **LUD-26.** Registration proofs are BIP-340 tagged hashes
  (`LNURLcash/register` etc.): every proof signed by an older wallet is
  refused. A username is `a-z0-9-_.` as sent (`Alice` is refused, not
  lowercased). The address fee is no longer advertised: the registration's
  `pr` is the quote. A repeated POST or PUT is a retry. `mint@<domain>?cx1=`
  finds a share's username. An internal transfer is a POST to the Lightning
  Address's callback; a `k1` on a GET is refused. A mint `comment` naming one
  of a registered share's next 20 keys is refused.

For operators: `BASE_FEE_MSAT` no longer needs to be whole sats, and is no
longer charged on splits. `MAX_K1S` now caps both `k1` and `p` per swap
(LUD-25 asks for at least 20, the minimum this setting accepts). The spark
backend is disabled for now (see "Spark funding source"): it cannot pay
every melt LUD-25 requires.

## Endpoints

| Endpoint        | Role                                                                          |
|-----------------|-------------------------------------------------------------------------------|
| `GET /`         | one-pager frontend: mint QR code (LNURL of the LUD-16 address), lightning address, mint limits, node info incl. capacity and mempool.space/amboss.space links |
| `GET /.well-known/lnurlp/{username}` | LUD-16 payRequest with LUD-25's `lnurlcash` object (`withdrawLink`, `mintPubkey`, `fees`). `mint`, `_` and `USERNAME` are the mint payRequest (`commentAllowed: 64`); a registered username is an ordinary Lightning Address (`{username}+{tag}` too) with the same `lnurlcash` and no `commentAllowed` |
| `GET /.well-known/lnurlp/mint?cx1=` | LUD-26 check: `{"status": "OK", "username"}` for a registered or held share, else `cx1 already used` or `unknown cx1` |
| `POST /.well-known/lnurlp/{username}` | LUD-26 register, form body `cx1=&sig=[&npub=]`. Never overwrites, and a share is never accepted twice; the same registration again is a retry. With `ADDRESS_FEE_MSAT`, answers `{"status": "OK", "pr"}` (the quote) and holds the username until paid |
| `PUT /.well-known/lnurlp/{username}` | LUD-26 update to a new share, form body `cx1=&sig=&newsig=`. A repeat is a retry |
| `DELETE /.well-known/lnurlp/{username}` | LUD-26 unregister, form body `sig=` by the key on file |
| `GET /p/cb?amount=&comment=` | Mint: `comment` is `cp1<Q>` or a bearer note's hex `h`. Answers the invoice with `lnurlcash.credit`; the same request again gets the same invoice. `disposable: false` ([LUD-11](../luds/11.md)) |
| `GET /p/{username}?amount=` | Auto-mint: once paid, credits the share's next unused note, as quoted. Takes a NIP-57 zap request as `nostr=`, see "Zaps" below |
| `POST /p/{username}` | LUD-26 internal transfer, form body `amount=&k1=`: burns the note (`amount` its full value) and credits it, free of fees, to the share's next unused note |
| `GET /w?k1=<spend>` / `GET /w?p=<cp1 or h>` | Informational withdrawRequest with `payLink` and `lnurlcash` (`mintPubkey`, `fees`, a timed `cs1` certificate `c`); never burns. `minWithdrawable` is the value rounded down to whole sats. A burned or pending note is worth 0 with no `c`; one never credited is `unknown note`. `Cache-Control: no-store` |
| `GET /w/cb?k1=&pr=` | Melt, LUD-03: `pr` from `minWithdrawable` to `maxWithdrawable`, or amountless. Its `OK` carries `pr` and `verify`; its retry, the same note into the same `pr`, gets the same answer. `Cache-Control: no-store` |
| `POST /w/cb` | Swap, form body: `k1` per note to burn, `p` per note to mint, one fewer `amount` than `p` (each `p` but the last worth its `amount`, the last the rest). Rotate, split and merge alike, free. Answers `"c": [...]`, a certificate per `p`; its retry gets the same answer. `Cache-Control: no-store` |
| `GET /verify/{token}` | LUD-21, by an unguessable token: for melts always, and for mint invoices unless `VERIFY_ENABLED=false`. A melt's answers `settled: false` in flight, `settled: true` with the preimage once burned, and `Not found` once its payment failed and the note was restored |
| `GET /.well-known/lnurlw/{username}` | **Theoretical/experimental**: withdraw-side mirror of the LUD-16 address - informational only, see below |
| `GET /.well-known/nostr.json` | [NIP-05](https://github.com/nostr-protocol/nips/blob/master/05.md), `?name=`: a registered username that also supplied an `npub` resolves as a Nostr identifier too - see "NIP-05" below |

**Bare-domain address** ([LUD-16](../luds/16.md)): the mint payRequest
answers for `mint`, the reserved `_` and the configured `USERNAME` alike, so
`mint@`, `_@` and `{USERNAME}@{BASE_URL host}` reach the same mint (LUD-26
has a WALLET find it at `mint@` and `_@` from the domain alone).
`text/identifier` in the payRequest's `metadata` echoes back whichever name
was actually queried.

**Note states** ([LUD-25](../luds/25.md)): every `Q` a request names is
answered by its state, with LUD-25's fixed reasons:

| `Q` is | `GET /w` | spend at `/w/cb` | a swap's `p`, a mint `comment` |
|---|---|---|---|
| unknown (never credited, never named by a mint invoice) | `unknown note` | `unknown note` | accepted |
| outstanding | its value, certified | accepted | `already in use` |
| pending (mid-melt, or named by an open mint invoice) | worth 0 | `pending` | `pending` |
| burned (spent, or named by an expired mint invoice) | worth 0 | `already in use` | `already in use` |

A spend that does not open its note is `Invalid spend.` (a key-path failure
is never explained), or for a `cw1` the script's own reason. If any spend or
`p` in a swap is refused, nothing is burned or minted. Retries - the same
swap, the same melt into the same `pr` while it stands, the same mint
request while its invoice is open - get their original answer.

**Swaps** ([LUD-25](../luds/25.md)): the caller (`WALLET`), never this mint,
generates every resulting note and discloses only its `cp1<Q>` (or, for a
plain bearer note, its hex `h`, the short form - see "Notes and spends"
below). This mint registers the new note under that Q directly and never
sees, generates, or persists its spend. Swaps are sent in the body of a
form POST so spends stay out of URLs and logs; a form POST needs no CORS
preflight, and every answer carries `Access-Control-Allow-Origin: *`.
`MAX_K1S` (default 100, at least 20) caps the `k1` and the `p` of one swap
(`too many k1`, `too many p`).

**Melts**: `/w/cb` replies `{"status": "OK", "pr", "verify"}` as soon as the
note is reserved, then pays `pr` in the background (LUD-03 step 6). A melted
note is never burned until that payment actually settles: meanwhile it is
pending, and once the payment is confirmed failed it is released back to
outstanding - which its `verify` reports as `Not found`. A payment whose
outcome cannot be confirmed either way leaves the note pending for the
reconcile loop rather than guessing (see `router._melt_pay`). A `pr` this
mint issued itself is refused (except its own address fee invoice, below),
and so is one another melt is paying or paid.

No spendable secret is ever persisted or, for a swap, even seen by this
mint: notes are stored keyed by their output key `hex(Q)`, and a mint
invoice's own preimage is discarded at invoice-creation time. This mint
disables uvicorn's per-request access log entirely (see `server.py`'s
lifespan) rather than leave secrets in server logs by default; run it behind
a reverse proxy if you want access logs for the other routes, and don't log
the query strings of `/w` and `/w/cb` there.

**Fees** (optional, [LUD-25](../luds/25.md)): charged only when value enters
this mint. Set `BASE_FEE_MSAT`/`FEE_PPM` and a mint of `amount` msat credits
`amount - BASE_FEE_MSAT - floor(amount * FEE_PPM / 1e6)`, in whole msat,
exactly what its invoice quotes as `lnurlcash.credit`. Advertised as
`lnurlcash.fees = {"base_msat", "ppm"}` on the mint payRequest, every
Lightning Address and every note's withdrawRequest (zeros when free). Swaps
are free, and a melt pays the note's value, routing paid from what minting
collected: its budget is never under `floor(value * ppm / 1e6)` (see
`router._melt_fee_limit_msat`). `MIN_MINT_MSAT` (default 10 sats) floors a
mint's credit, and LUD-25's own 1000 msat floor always applies;
`minSendable` is grossed up so paying it clears both.

**Sunset** (optional): set `SUNSET_MINT=true` to wind this mint down.
Minting and swaps with more `p` than `k1` (splits) are refused, since both
grow the number of outstanding notes; rotates, merges and melts are left
alone, so holders can still consolidate and redeem. Off by default.

**Offline verification** ([LUD-25](../luds/25.md)): every outstanding note
is certified. `lnurlcash.mintPubkey` - the funding source node's own
identity, the same key it signs BOLT-11 invoices with - is on the mint
payRequest and every withdrawRequest, and the informational GET and every
swap carry `cs1` certificates: a recoverable signature over
`LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t>`, `t` the Unix time of
signing, carried in the payload (`r || s || recovery-id || u32 t`) and the
amount in the certificate's own human-readable part, letting a holder verify
a note's issuer, value and age without contacting the mint (see
`signing.py`). Notes are signed via the funding source's own signmessage RPC
(lnd's `/v1/signmessage`, cln's `signmessage`), which both wrap the message
with the standard "Lightning Signed Message:" prefix and double-sha256 it.
The spark backend has no signmessage, so it derives a **dedicated signing
key from the wallet's own seed** (`m/25'/0'/0'`, outside spark's own
`m/8797555'` key tree) and signs the exact LUD-25 digest locally (RFC6979,
recoverable). LUD-25 only *recommends* the node-id key - `mintPubkey` may be
any secp256k1 key - so wallets verify spark-minted notes exactly like
lnd/cln ones (see `spark._lud25_signing_key`). Rotating the mnemonic rotates
the key. A note that cannot be certified right now (the node is
unreachable) is neither described nor minted by a swap: the request fails
and nothing changes.

**Notes and spends** ([LUD-25](../luds/25.md)): every note is a BIP-341
taproot output key `Q`, and every `k1` is a spend of one, handed to Bitcoin
Core's own interpreter ([lnurlcash-kernel](../lnurlcashkernel), see
`spend.py`) as input 0 of LUD-25's canonical spend transaction. The wire
values are bech32m (BIP-350):

- **`cp1<Q>`** - a note, its 32-byte x-only output key. Goes on `comment`
  (`/p/cb`, minting), `p` (a swap, and `/w`'s lookup). Never enough to
  redeem anything on its own.
- **`ck1<Q><sig>`** - a key-path spend: a BIP-340 signature by `Q` over the
  canonical spend transaction's sighash for this mint's domain. Goes on `k1`.
- **`cw1<...>`** - a script-path spend: a leaf script, its control block,
  its witness, and the redeemer's signed `nLockTime`/`nSequence`. Goes on
  `k1`. Any leaf Core accepts is accepted - except tapscript's upgrade hooks
  (an unknown leaf version, or any `OP_SUCCESSx`), which consensus would
  accept unconditionally and are refused instead.
- **`cs1<sig || t>`** - this mint's issuance certificate, see Offline
  verification.

**Short forms**: a plain bearer note (BIP-341's NUMS key, one
`OP_SHA256 <h> OP_EQUAL` leaf) is fully determined by `h`, so 64 hex
characters in `k1` are its preimage (this mint builds the `cw1` itself), and
64 hex characters where a `cp1` goes are `h`.

**Domains**: a signature is bound to its note's domain via the canonical
transaction's prevout: the host of `withdrawLink`, lowercased, in A-label
(punycode) form, without port, userinfo or trailing dot. This mint accepts
every domain it answers on - `BASE_URL`'s, and `ONION_URL`'s if set - and
nothing else, so a spend seen by another mint can't be replayed here.
Certificates and LUD-26 proofs commit to the same string.

**Time**: the kernel never reads a clock. A timelock "verified" here means
this mint asserted its own: a `cw1`'s signed `nLockTime` must be a Unix time
not in the future, and a relative lock (BIP-68 time type only) counts from
when this mint credited the note. That is custodial policy, never a proof.

**Lightning Address registration & auto-mint** ([LUD-26](../luds/26.md)): a
WALLET registers `{username}` at the very address it claims, `POST
/.well-known/lnurlp/{username}` with a form body: `cx1`, one of its shares
(an extended public key, `chain_code || P`), and `sig`, a BIP-340 signature by
that share's own key over `tagged_hash("LNURLcash/register",
"<domain>:<username>:<cx1>")`. A valid POST is answered by the first of: the
same registration again is a retry (answered as the first, its `pr` while
held); a share whose key this mint ever accepted is `cx1 already used`; a
registered or held username is `already registered` - so a registration is
never overwritten and a captured proof never applies twice. A username is
`a-z0-9-_.` as sent (`Alice` is refused, not lowercased); `mint`, `_` and
`USERNAME` are the mint's own address and never registrable, nor is any name
with a `+`: `{username}+{tag}` is the same address. `GET
/.well-known/lnurlp/mint?cx1=` finds a share's username from its `cx1`, as a
recovering WALLET does.

Once registered, paying `{username}@{BASE_URL host}` auto-mints a note on the
share's next unused key, credited as quoted, which this mint derives itself
with BIP-32 CKDpub and picks only when the payment settles, never when the
invoice is issued, so unpaid invoices leave no unused index behind (a
background poll settles these invoices, since no lookup can name their note
before then; LUD-21 verify does too). It skips any index already used. Since
a `cx1` is public, anyone could name a share's next keys in mint invoices
they never pay, burning them one by one to hide the share's later notes from
recovery: a mint `comment` naming one of the 20 keys after a share's next
index is refused. Set `USERNAME_REGISTRATION_ENABLED=false` to turn this off
entirely (same off-switch convention as `NIP05_ENABLED`).

**Address fee** (optional, LUD-26): set `ADDRESS_FEE_MSAT` to charge for
each registration, against spam. A valid registration is then answered with
`{"status": "OK", "pr": <invoice for the fee>}` - the quote, since no fee is
advertised in advance - and its username is held for it: not published, not
auto-minting and taken for anybody else until that invoice is paid, then
registered (a background poll notices the payment, as does a lookup of the
address); it is released if the invoice, which expires after an hour, goes
unpaid. The share is accepted at hold time, so it is never registered again
either way. Pay it from any wallet, or melt a note here: `GET
/w/cb?k1=<spend>&pr=<the fee invoice>` then burns the note and registers the
username in one step, with nothing routed (the fee invoice must be within the
note's melt bounds), and burns nothing if the invoice is no longer payable.
A `PUT` charges no fee; a `DELETE` refunds none. Default `0`, free.

**Internal transfers** (LUD-26): a payer holding a note on this mint sends
the note itself to the address's callback, `POST /p/{username}` with form
body `amount=<the note's full value>&k1=<spend>`, instead of paying an
invoice. The note is burned and its full value credited, free of fees, to the
share's next unused key, which the payer never learns; a retry is answered as
the first. To pay part of a note, split off the exact amount first. A `k1` at
any pay callback other than this POST is refused.

`PUT /.well-known/lnurlp/{username}` moves a registered name to a new share
without ever freeing it: form body `cx1` (the new share), `sig` by the key on
file over `tagged_hash("LNURLcash/update", "<domain>:<username>:<new cx1>")`,
and `newsig` by the new share over the register digest. A repeat is a retry.
Auto-mint then starts over at the new share's index 0. `DELETE
/.well-known/lnurlp/{username}` with `sig` by the key on file over
`tagged_hash("LNURLcash/unregister", "<domain>:<username>")` frees the name.
A `PUT` or `DELETE` for a free or held username is `unknown user`.

A username registered before LUD-26 holds the old 64-byte `cx1` and keeps
auto-minting under the old purpose-2 tweak, so it keeps working through the
upgrade; its owner moves it to a share with a `PUT` signed by the old branch
key.

**NIP-05** ([nostr-protocol/nips#05](https://github.com/nostr-protocol/nips/blob/master/05.md),
optional): registration also takes `npub` - a WALLET's own Nostr
public key, NIP-19 bech32-encoded - which doubles `{username}@{BASE_URL host}`
as a Nostr identifier too, not just a Lightning Address. `GET
/.well-known/nostr.json?name={username}` then resolves it, the same query
any NIP-05-aware Nostr client already makes. Only ever answers the one `name`
asked about (never this mint's whole directory, even with no `name` at all),
and only for a username that supplied an `npub` - an unregistered or
`npub`-less name just comes back as an empty map, NIP-05's own "not found",
never a 404. Set `NIP05_ENABLED=false` to turn this off
entirely (404, same off-switch convention as `VERIFY_ENABLED`) - `?npub=` is
then rejected outright at registration too, rather than stored for an
endpoint that won't resolve it. Independent of
`USERNAME_REGISTRATION_ENABLED`: an operator can allow registration while
keeping npub resolution off, or the reverse.

**Zaps** ([NIP-57](https://github.com/nostr-protocol/nips/blob/master/57.md),
optional): set `NOSTR_KEY` (32 bytes of hex, this mint's own Nostr key) and
a registered username's payRequest carries `allowsNostr: true` and
`nostrPubkey`. A zapping client then sends its kind 9734 zap request as
`/p/{username}?nostr=`; this mint checks it the way the NIP's Appendix D says (a
valid signature, exactly one `p`, at most one `e`, a `relays` tag, an
`amount` that matches), binds the invoice to it by description hash, and
mints the note on the username's share exactly as any other payment there.
Once the invoice settles (polled every `ZAP_POLL_INTERVAL_SECONDS`, default
5) it publishes the kind 9735 receipt, signed with `NOSTR_KEY`, to the relays
the request named plus `NOSTR_RELAYS`, so the zap shows up in clients like
any other. Publish-only: this mint never subscribes to a relay, dials only
`wss://` relays and at most eight from a request, and polls only the newest
hundred unpaid zap invoices of the last hour. It attests to what was paid,
not to whom the payer meant it: it holds no Nostr key for a username, so `p`
is whatever the zapper's client put there, and a receipt naming another
username's owner here is one a client cannot tell from a real one. Every
multi-user LNURL provider signing with one key has the same gap. Needs an lnd or
cln funding source, the two that let a caller set an invoice's description
hash; on spark zaps stay off. The fixed identity (`USERNAME`/`_`) is never
zappable: it has no share for the note to land on.

**Verify** ([LUD-21](../luds/21.md)): every `verify` URL is an unguessable
random token, never derived from the invoice or its payment hash, which the
payer's wallet and anyone it shows the invoice to knows (LUD-25). A mint
invoice's `verify` is handed out unless `VERIFY_ENABLED=false`, which also
makes every mint token answer `Not found`; its `preimage`, once settled,
redeems nothing - the note's spend is the WALLET-held secret behind
`comment`, or a share's key - and is fetched live from the funding source,
never cached. A melt's `verify` is LUD-25's own and always on: `settled:
false` while its payment is in flight, `settled: true` with the outgoing
payment's preimage once the note is burned - a BOLT-11 `pr` commits to
`payment_hash = sha256(preimage)`, so anyone holding both can confirm the
melt without trusting this mint - and `Not found` once its payment failed
and the note was restored.

**Mint address** (theoretical, experimental): `GET
/.well-known/lnurlw/{username}` is the withdraw-side mirror of the LUD-16
lightning address (`/.well-known/lnurlp/{username}`) - same `{username}`,
same unknown-user 404, but on the withdraw side instead of pay. There is
**no LUD number for this** and it is **not a functional LUD-03
withdrawRequest**: this mint only ever custodies bearer notes, never
per-user accounts, so there is no balance behind `{username}` for anyone
to actually withdraw - unlike `/w`, its response carries no `k1`. It exists
purely so a wallet or directory resolving `{username}@{host}` on its
withdraw side learns something useful instead of a bare 404: this mint's
own node identity (alias, color, capacity, channel/peer counts - see below),
`minWithdrawable`/`maxWithdrawable` mirroring the amount bounds a freshly
minted note can actually fall into (`MIN_MINT_MSAT`, and `MAX_SENDABLE_MSAT`
itself net of whatever mint fee is configured - the same fee-aware
treatment the LUD-16 address's own `minSendable` already gets on the floor
side, see `router.max_mintable_msat`), and `payLink` pointing back at
`/.well-known/lnurlp/{username}` - completing the loop that address's own
`lnurlcash.withdrawLink` starts. `callback` points at the real `/w` for LUD-03 shape
symmetry, but with no `k1` to append, calling it yields nothing more than
`/w`'s own "unknown note" - never a way to draw on this mint's funds.

**Capacity**: `NodeInfo.capacity` (msat, same as every other amount in this
codebase - frontend one-pager and the mint address response above, as
`nodeCapacity`) is this node's total *publicly announced* channel
capacity, and only that - never a private/authenticated view of this
node's own channels, so the number reported here is never more than what
this node's public presence already gives away on its own. Not part of
either backend's plain getinfo, so it costs a second call alongside it,
deliberately sourced from the public graph: lnd's `GET
/v1/graph/node/{pubkey}` (self-lookup, `total_capacity`, converted from
sats) and cln's `listchannels` filtered to `source=<own id>` (summed
directly from `amount_msat`), the same
`total_capacity`/`channel_announcement`s any other node on the network
already sees. Neither can be used to read this node's own private/
unannounced channels or their local/remote balance split the way
`ListChannels`/`listfunds` could. Best effort: a failure here (nothing
announced in the graph yet, or - a common gap after upgrading - a
macaroon/rune baked before `GetNodeInfo`/`listchannels` were added to the
required set below) is logged as a warning and leaves capacity at `0`
rather than failing the whole node lookup; check the logs for "could not
fetch capacity" if it's unexpectedly `0` on a node that does have public
channels.

**Node info caching**: `node.cached_fetch_node_info` (used by the frontend
one-pager, the mint-address endpoint and LUD-25's `mintPubkey` - a node's
identity key never changes - but not by the startup connectivity check or
the background health monitor, which need a live, uncached probe) keeps the last successful result in-process for up
to an hour, so repeated page views or `.well-known/lnurlw/{username}`
lookups don't each cost a fresh getinfo (plus the capacity/color RPCs
alongside it) against the funding source - a node's identity and channel
counts don't change minute to minute. A failed fetch is never cached, so
a momentary outage can recover on the very next request rather than
reporting "unreachable" for a full hour.

The frontend one-pager also links this node's pubkey out to
[mempool.space](https://mempool.space) and
[amboss.space](https://amboss.space) (their Lightning node explorer
pages) once it has one to link to.

**Tor**: set `ONION_URL` to this mint's hidden service address (e.g.
`http://<v3-address>.onion`) to advertise it on the frontend one-pager as an
alternative way to reach the mint, alongside its clearnet QR/address. This
isn't just cosmetic: if a wallet is actually connecting through that address,
`ONION_URL` is used as the base for the LNURL/callback URLs *instead of*
`BASE_URL` (see `config.py`'s `public_base_url`) - otherwise a fixed clearnet
`BASE_URL` would leak into a Tor visitor's QR code, pointing their wallet's
callback at a host it can't (or shouldn't have to) reach, breaking payment
over Tor entirely. Running the hidden service itself is outside this app's
scope - point a Tor `HiddenServiceDir` (or an onion-services-capable reverse
proxy) at whatever host/port this mint is already listening on, the same way
you'd front it with Caddy/nginx for clearnet.

## Run

```sh
uv sync
FORWARDED_ALLOW_IPS=* uv run uvicorn lnurl_mint.server:app --reload
```

Configure the funding source via `.env` (see `.env.example`): lnd or cln
REST (the spark backend is disabled, see "Spark funding source" below).
Without one, minting, melting and swaps are
unavailable: every note must be certified (LUD-25).

Run exactly **one process** per `DATABASE_PATH`: no `--workers` greater than 1,
and no second container sharing the same database file. Note reservation,
burning, and melt reconciliation are coordinated inside a single process (a
module-level lock plus in-process background tasks over one sqlite connection) -
a second process silently voids those guarantees: at best spurious "database is
locked" errors, at worst double spends.

**cln rune**: this mint only ever calls `invoice`, `xpay`, `signmessage`,
`listinvoices`, `listpays`, `getinfo` and `listchannels` (see `node.py`) -
`listchannels` reads the *public* gossip store (for `capacity`, see
above), never this node's own private `listfunds` view - so scope
`FUNDINGSOURCE_RUNE` to just those instead of handing it a full-access
rune:

```sh
lightning-cli createrune restrictions='[["method=invoice","method=xpay","method=signmessage","method=listinvoices","method=listpays","method=getinfo","method=listchannels"]]'
```

The command's JSON output's `rune` field is the value for `FUNDINGSOURCE_RUNE`.
The single `[...]` restriction is an OR list (any of these seven methods, and
nothing else) - a comma-separated top-level list instead would AND further
restrictions on top (e.g. `pnum=0` to also disallow all requests with
parameters).

**lnd macaroon**: `admin.macaroon` works, but this mint only ever calls
`AddInvoice`/`LookupInvoice`, the router's `SendPaymentV2`/`TrackPaymentV2`,
`SignMessage`, `GetInfo` and `GetNodeInfo` (see `node.py`) - scope
`FUNDINGSOURCE_MACAROON` to just those instead of handing it full admin
access:

```sh
lncli bakemacaroon invoices:write invoices:read offchain:write offchain:read message:write info:read --save_to=lnurl-mint.macaroon
```

`info:read` (already included above for `GetInfo`) also covers
`GetNodeInfo` (a public-graph lookup, used for `capacity` - see
above), so no extra permission is needed beyond what this mint already
requires.

Set `FUNDINGSOURCE_MACAROON` to the hex-encoded contents of that file
(`xxd -p -c1000 lnurl-mint.macaroon`, or drop `--save_to` to have `lncli`
print the hex directly instead of writing a file). `message:write` is the
one easy to leave out and the one that breaks quietly: without it,
`SignMessage` calls fail, and since LUD-25 makes certifying every note a
MUST, a scoped-too-narrow macaroon shows up as every `/w` lookup and swap
failing with "Notes cannot be certified right now" - check the logs for
`sign_note: could not sign via lnd funding source: ...` if that happens.

### Spark funding source

> **Disabled.** `FUNDINGSOURCE_BACKEND=spark` is refused at startup: the
> spark SDK pays only sat-aligned invoices that carry an amount, while LUD-25
> (luds `b071263`) requires a mint to pay an amountless melt invoice and one
> from a note's value rounded down to whole sats. The code below is kept so
> the backend can be re-enabled once it can; the rest of this section
> describes it as it was.

`FUNDINGSOURCE_BACKEND=spark` funds the mint from a
[spark](https://github.com/breez/spark-sdk) wallet instead of a Lightning
node - no channels, no inbound liquidity, no node ops: the mint holds a
spark balance and pays/receives over Lightning through its SSP. The whole
node contract is implemented in `lnurl_mint/spark.py`, on top of the
Breez Spark SDK's Python bindings:

```sh
uv sync --extra spark   # breez-sdk-spark is an optional ~20MB native dep
```

```sh
FUNDINGSOURCE_BACKEND=spark
FUNDINGSOURCE_SPARK_MNEMONIC=<12/24 BIP39 words>
FUNDINGSOURCE_SPARK_API_KEY=<breez api key>
# optional: FUNDINGSOURCE_SPARK_NETWORK (mainnet|regtest),
# FUNDINGSOURCE_SPARK_STORAGE_DIR (default: spark-wallet/ next to
# DATABASE_PATH), FUNDINGSOURCE_SPARK_SYNC_INTERVAL_SECS (default 15)
```

The mnemonic is the wallet's entire key material - a hot wallet seed;
the API key is free from
[Breez](https://breez.technology/request-api-key/). The SDK keeps its own
sqlite store under `FUNDINGSOURCE_SPARK_STORAGE_DIR` and runs background
sync/claim tasks inside the mint's process (built once at startup,
disconnected at shutdown) - same single-process rule as `DATABASE_PATH`:
never share the storage dir between two processes.

Behavioral differences worth knowing (details in `spark.py`'s module
docstring):

- **The mint never sees a mint-invoice's preimage.** The SSP generates
  and holds it; with comment protection mandatory the preimage is pure
  proof-of-payment (never the note's secret), and LUD-21 verify fetches
  it live from the SDK after settlement - the
  store-hashes-not-secrets policy holds either way, just more literally.
- **LUD-25 offline verification via a dedicated seed-derived key** - see
  above: full spec-conformant signatures (same digest, same wire format,
  verified by wallets identically to lnd/cln notes), signed locally
  rather than via the SDK.
- **Melt payments always take the Lightning route** (never a spark-routed
  shortcut) and are idempotent per invoice payment hash, and a melt whose
  SSP quote exceeds the fee budget is rejected before anything is paid.
  A melt payment the backend has no record of is **never** declared
  "not paid" from absence - the SDK persists its payment row only after
  the SSP accepts the payment, and its sync swallows reconciliation
  failures, so absence is indeterminate (the note stays pending) unless
  the SDK itself reports the payment failed, or this process provably
  never sent it: a prepare/fee-quote rejection, a fractional-sat melt
  (see below), or an insufficient-funds failure while selecting leaves -
  the common underfunded-wallet case, whose note restores immediately.
  That trade means: don't restart with unexplained pending melts; the
  only melts needing manual resolution are pre-restart rejections and
  genuinely ambiguous send errors - the safe direction of every
  ambiguity is "keep the note".
- **Settlement detection is bounded by
  `FUNDINGSOURCE_SPARK_SYNC_INTERVAL_SECS`** (default 15s): that's how
  long after a payment lands that mint/verify can first notice, since
  the SDK's own background sync is what refreshes its payment records.
  The health check probes both the coordinator operators and the SSP
  (breez-sdk-spark 0.23 silently swallows sync failures, and either
  service can fail while the other is up), so an unreachable Spark
  network or a revoked Breez API key actually surfaces in the health
  monitor - at the cost of one expiring 1-sat probe invoice at the SSP
  per health tick (see `FUNDINGSOURCE_HEALTH_CHECK_INTERVAL_SECONDS`).
- **Amounts are sat-aligned on both sides**: the SDK's bolt11 surface is
  sat-denominated, so a fractional-sat `/p/cb` amount is rejected with a
  logged error rather than rounded, and a fractional-sat or amountless melt
  invoice is rejected the same way (LUD-25's melt bounds let a wallet pay a
  note with a msat remainder from its value rounded down to whole sats) - the SDK would otherwise CEIL it into whole
  sats of spark leaves, debiting more than the note's value (and tiny
  fractional notes from splits would let a holder over-drain the wallet
  by repeated melting).
- **The frontend's Channels/Peers/Capacity rows are zeros** for spark -
  a spark wallet has none of those, and its balance is private (unlike a
  Lightning node's public channel capacity), so it is deliberately not
  published there.

A live smoke check against mainnet (invoice creation, settlement
lookups, LUD-25 signing, and a melt-path fee quote - moves no funds by
default):

```sh
uv run python scripts/spark_mainnet_check.py --api-key-file breez-api.key
```

The nix package does not ship this backend (the prebuilt wheel isn't
packaged in nixpkgs) - use uv or Docker (`uv sync --extra spark` in your
own image build) for spark-funded mints.

## Docker

```sh
mkdir -p data && touch data/mint.db
docker run --restart always -d --name lnurl-mint \
  --network host \
  --user "$(id -u):$(id -g)" \
  -e PORT=8111 \
  -e DATABASE_PATH=/app/data/mint.db \
  --env-file .env \
  -v "$(pwd)/data:/app/data" \
  lnurlcash/lnurl-mint          # or: make run
```

The image runs as a non-root user; `--user` matches it to whichever host
user owns `data/` so it can write `mint.db` and its sqlite journal/WAL
files (which must live in the *same directory*, not just the db file
itself - a plain `-v .../mint.db:/app/mint.db` file mount isn't enough).

`--network host` lets `FUNDINGSOURCE_URL=https://localhost:3010` in `.env`
reach a node running on the host directly, no `host.docker.internal`
workaround needed - the tradeoff is no port remapping (`PORT` picks what the
app listens on) and no network isolation. If your lnd/cln cert lives on the
host, bind-mount it in too (`-v /host/path/tls.cert:/tls.cert:ro`, then set
`FUNDINGSOURCE_CERT_PATH=/tls.cert`).

Prefer real network isolation? Drop `--network host` and use `-p
<host-port>:8111` instead, same as any other container. Front it with a
reverse proxy for TLS if it's reachable from the internet.

## Nix

The flake provides the package, a dev shell, and a NixOS module:

```sh
nix build                              # builds the app, running the full test suite
nix run                                # serves via uvicorn (needs BASE_URL, see below)
nix develop                            # python + all deps + pinned test/lint tooling
                                       # (coincurve prebuilt from nixpkgs - no venv,
                                       # no sdist builds); run pytest against the tree
nix flake check                        # package + module eval + a VM smoke test
```

On NixOS, run the mint as a hardened systemd service:

```nix
{
  inputs.lnurl-mint.url = "github:dni/lnurl-mint";

  outputs = { nixpkgs, lnurl-mint, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        lnurl-mint.nixosModules.lnurl-mint
        {
          services.lnurl-mint = {
            enable = true;
            # verifyEnabled = true is the default - set false to 404
            # /verify entirely (see "The observer race, plainly" above)
            settings.BASE_URL = "https://mint.example.com";
            fundingSource = {
              backend = "cln";
              url = "https://localhost:3010";
            };
            # credentials stay out of the nix store - this file carries
            # FUNDINGSOURCE_RUNE (or FUNDINGSOURCE_MACAROON for lnd)
            environmentFiles = [ "/run/secrets/lnurl-mint" ];
          };
        }
      ];
    };
  };
}
```

The service runs with a dynamic user and a locked-down sandbox
(`ProtectSystem=strict`, `NoNewPrivileges`, restricted address families,
...), state in `/var/lib/lnurl-mint` (mode 0750 - mint.db and the logs hold
payment hashes and amounts). `BASE_URL` is required, by assertion at eval
time. The module composes with the rest of your node config the way you'd
expect - point `FUNDINGSOURCE_URL` at your clnrest/lnd REST and scope the
rune/macaroon as described above.

The nix build is pinned to `flake.lock`'s nixpkgs and runs the full test
suite in the build sandbox, so a python dependency that is added or
re-pinned in `pyproject.toml` without updating `nix/package.nix` fails the
`nix` CI job on that very PR - bump the `dependencies` list there when
`pyproject.toml` changes. `bolt11` is not in nixpkgs and is vendored in
`nix/package.nix` - bump its pinned commit and `hash` there alongside any
bolt11 version bump in `pyproject.toml`/`uv.lock`.

The Python scope is intentionally unmodified so dependencies can use
nixpkgs' binary cache. Nixpkgs patches `certifi` to use the system `cacert`
bundle rather than its bundled certificates, so its version may be below
the PyPI security floor while using an updated trust store. Both the
package build and `nix flake check` verify that the default bundle excludes
the `emSign ECC Root CA - G3` root covered by PYSEC-2026-4320. Keep that
check when updating nixpkgs; the newer `certifi` requirement for pip/uv
remains unchanged.

## Test

```sh
uv run pytest
```

The `/docs` Swagger UI assets are gitignored and fetched at build time
(pinned version + sha256, see `scripts/fetch_swagger_ui.py`), so on a fresh
clone the docs tests need them first: `make test` fetches them for you, or
run `uv run python scripts/fetch_swagger_ui.py` before a bare `uv run
pytest` (same inside `nix develop`).

## Release

Pushing a `v*` tag (`git tag v1.2.0 && git push origin v1.2.0`) triggers
`.github/workflows/release.yml`, which:

* builds the image and pushes `lnurlcash/lnurl-mint` to Docker Hub, tagged `1.2.0`,
  `1.2`, `1`, and `latest`
* creates a GitHub Release for the tag (via `gh release create
  --generate-notes`), with notes auto-generated from the commits/PRs merged
  since the previous tag
