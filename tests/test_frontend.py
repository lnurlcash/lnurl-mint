from datetime import date

from bech32 import bech32_decode, convertbits
from fastapi.testclient import TestClient

from lnurl_mint.config import settings
from lnurl_mint.db import notes
from lnurl_mint.frontend import lnurl_encode

ONION = "http://abcdefghijklmnop1234567890abcdefghijklmnop1234567890abcdefgh.onion"


def lnurl_decode(lnurl: str) -> str:
    hrp, data = bech32_decode(lnurl.lower())
    assert hrp == "lnurl" and data is not None
    decoded = convertbits(data, 5, 8, False)
    assert decoded is not None
    return bytes(decoded).decode()


def test_index_shows_title_description_qr_and_address(client: TestClient):
    response = client.get("/")
    assert response.status_code == 200
    assert settings.title in response.text
    assert settings.description in response.text
    assert "<svg" in response.text
    assert f"{settings.username}@testserver" in response.text
    # the QR/copy string is the bech32 LNURL of the mint's LUD-16 payRequest
    assert lnurl_encode(f"http://testserver/.well-known/lnurlp/{settings.username}") in response.text


def test_index_links_to_the_wallet_with_this_mints_address(client: TestClient):
    response = client.get("/")
    assert "https://wallet.lnurlcash.com" in response.text
    assert f"{settings.username}@testserver" in response.text


def test_index_shows_footer_links(client: TestClient):
    from lnurl_mint import __version__

    response = client.get("/")
    assert 'href="https://github.com/dni/lnurl-mint"' in response.text
    assert 'href="/docs"' in response.text
    assert f"v{__version__}" in response.text


def test_index_shows_node_info(client: TestClient, node):
    response = client.get("/")
    assert "fakenode" in response.text
    assert f"{node.pubkey}@127.0.0.1:9735" in response.text


def test_index_shows_every_advertised_connect_string(client: TestClient, node):
    # a node behind Tor as well as clearnet advertises more than one
    # address (see node.NodeInfo.uris) - the page must surface all of
    # them, not just the first.
    node.uris = [f"{node.pubkey}@1.2.3.4:9735", f"{node.pubkey}@xyz.onion:9735"]
    response = client.get("/")
    assert f"{node.pubkey}@1.2.3.4:9735" in response.text
    assert f"{node.pubkey}@xyz.onion:9735" in response.text


def test_index_shows_explorer_links(client: TestClient, node):
    response = client.get("/")
    assert f"https://mempool.space/lightning/node/{node.pubkey}" in response.text
    assert f"https://amboss.space/node/{node.pubkey}" in response.text


def test_index_without_funding_source(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "fundingsource_backend", None)
    response = client.get("/")
    assert response.status_code == 200
    assert "No funding source configured." in response.text


def test_base_url_setting_overrides_request_url(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "base_url", "https://mint.example")
    response = client.get("/")
    assert lnurl_encode(f"https://mint.example/.well-known/lnurlp/{settings.username}") in response.text
    assert f"{settings.username}@mint.example" in response.text

    pay = client.get(f"/.well-known/lnurlp/{settings.username}").json()
    assert pay["callback"] == "https://mint.example/p/cb"
    assert pay["lnurlcash"]["withdrawLink"] == "https://mint.example/w"
    assert f"{settings.username}@mint.example" in pay["metadata"]


def test_lnurl_encode_roundtrip():
    url = "https://mint.example/p"
    lnurl = lnurl_encode(url)
    assert lnurl.startswith("LNURL1")
    assert lnurl_decode(lnurl) == url


def test_lightning_address_serves_the_pay_request(client: TestClient):
    data = client.get(f"/.well-known/lnurlp/{settings.username}").json()
    assert data["tag"] == "payRequest"
    assert data["lnurlcash"]["withdrawLink"] == "http://testserver/w"
    assert f'["text/identifier", "{settings.username}@testserver"]' in data["metadata"]


def test_lightning_address_rejects_unknown_username(client: TestClient):
    data = client.get("/.well-known/lnurlp/nobody").json()
    assert data["status"] == "ERROR"


def test_lightning_address_serves_the_reserved_bare_domain_username(client: TestClient):
    # LUD-16: `_` is reserved for a bare-domain address (no visible user
    # part) - answers for the exact same identity as settings.username,
    # but text/identifier echoes back `_`, the name actually queried, not
    # settings.username - a WALLET resolving `_@host` should see that
    # confirmed, not a different-looking identity
    data = client.get("/.well-known/lnurlp/_").json()
    assert data["tag"] == "payRequest"
    assert data["lnurlcash"]["withdrawLink"] == "http://testserver/w"
    assert '["text/identifier", "_@testserver"]' in data["metadata"]


def test_mint_address_combines_withdraw_and_node_info(client: TestClient, node):
    data = client.get(f"/.well-known/lnurlw/{settings.username}").json()
    assert data["tag"] == "withdrawRequest"
    assert data["callback"] == "http://testserver/w"
    assert data["payLink"] == f"http://testserver/.well-known/lnurlp/{settings.username}"
    assert data["minWithdrawable"] == settings.min_mint_msat
    assert data["maxWithdrawable"] == settings.max_sendable_msat
    assert data["nodeAlias"] == "fakenode"
    assert data["nodeUri"] == f"{node.pubkey}@127.0.0.1:9735"
    assert data["nodeColor"] == "#3399ff"
    assert data["nodeCapacity"] == 750_000_000
    assert data["nodeNumChannels"] == 3
    assert data["nodeNumPeers"] == 5
    assert data["mintPubkey"] == node.pubkey
    # theoretical/informational only - no real note k1 backs this address
    assert "k1" not in data


def test_mint_address_reports_every_advertised_connect_string(client: TestClient, node):
    node.uris = [f"{node.pubkey}@1.2.3.4:9735", f"{node.pubkey}@xyz.onion:9735"]
    data = client.get(f"/.well-known/lnurlw/{settings.username}").json()
    assert data["nodeUri"] == f"{node.pubkey}@1.2.3.4:9735"
    assert data["nodeUris"] == node.uris


def test_mint_address_max_withdrawable_accounts_for_mint_fee(client: TestClient, node, monkeypatch):
    # maxWithdrawable must reflect what a note can actually net, not the raw
    # MAX_SENDABLE_MSAT setting - paying the full max still has the
    # configured fee withheld (see router.max_mintable_msat), the same
    # fee-aware treatment the LUD-16 address's own minSendable already gets on the floor
    monkeypatch.setattr(settings, "base_fee_msat", 1000)
    data = client.get(f"/.well-known/lnurlw/{settings.username}").json()
    assert data["maxWithdrawable"] == settings.max_sendable_msat - 1000


def test_mint_address_rejects_unknown_username(client: TestClient):
    data = client.get("/.well-known/lnurlw/nobody").json()
    assert data["status"] == "ERROR"


def test_mint_address_serves_the_reserved_bare_domain_username(client: TestClient, node):
    data = client.get("/.well-known/lnurlw/_").json()
    assert data["tag"] == "withdrawRequest"
    # payLink still points at the canonical settings.username address - the
    # `_` alias names the same identity, not a different one to advertise
    assert data["payLink"] == f"http://testserver/.well-known/lnurlp/{settings.username}"


def test_mint_address_without_funding_source(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "fundingsource_backend", None)
    data = client.get(f"/.well-known/lnurlw/{settings.username}").json()
    assert data["tag"] == "withdrawRequest"
    assert data["payLink"] == f"http://testserver/.well-known/lnurlp/{settings.username}"
    assert "nodeAlias" not in data


def test_mint_address_reports_the_configured_sunset_date(client: TestClient, node, monkeypatch):
    monkeypatch.setattr(settings, "sunset_date", date(2026, 12, 31))
    data = client.get(f"/.well-known/lnurlw/{settings.username}").json()
    assert data["sunsetDate"] == "2026-12-31"


def test_mint_address_omits_sunset_date_when_unset(client: TestClient, node):
    data = client.get(f"/.well-known/lnurlw/{settings.username}").json()
    assert "sunsetDate" not in data


def test_mint_address_reports_outstanding_msat(client: TestClient, monkeypatch):
    # NoteStore.outstanding_msat's own correctness (materialization,
    # rotate/melt bookkeeping) has its own tests in test_verify.py against
    # an isolated NoteStore - this only checks the endpoint echoes it
    # verbatim, without depending on the test session's shared database
    monkeypatch.setattr(notes, "outstanding_msat", lambda: 123_000)
    data = client.get(f"/.well-known/lnurlw/{settings.username}").json()
    assert data["outstandingNotesMsat"] == 123_000


def test_index_shows_outstanding_value(client: TestClient, monkeypatch):
    monkeypatch.setattr(notes, "outstanding_msat", lambda: 2000)
    response = client.get("/")
    assert "Outstanding notes" in response.text
    assert "2 sats" in response.text


def test_index_shows_outstanding_value_even_while_sunsetting(client: TestClient, monkeypatch):
    # unlike the Mint table (hidden while sunsetting, since there's nothing
    # left to mint), a sunsetting mint still owes every outstanding note -
    # that's exactly when a holder most wants to see this number
    monkeypatch.setattr(notes, "outstanding_msat", lambda: 2000)
    monkeypatch.setattr(settings, "sunset_mint", True)
    response = client.get("/")
    assert "Outstanding notes" in response.text
    assert "2 sats" in response.text


def test_index_shows_capacity_and_mint_limits(client: TestClient, node):
    response = client.get("/")
    assert "750,000 sats" in response.text
    assert f"{settings.min_mint_msat // 1000:,} sats" in response.text
    # fee-free test settings (see conftest.py) - the fee-adjusted ceiling
    # equals the raw setting here, the adjustment itself is exercised below
    assert f"{settings.max_sendable_msat // 1000:,} sats" in response.text


def test_index_max_amount_accounts_for_mint_fee(client: TestClient, node, monkeypatch):
    monkeypatch.setattr(settings, "base_fee_msat", 1000)
    response = client.get("/")
    assert f"{(settings.max_sendable_msat - 1000) // 1000:,} sats" in response.text


def test_index_while_sunsetting_offers_nothing_to_pay(client: TestClient, node, monkeypatch):
    """The page must not invite the one request the mint now refuses: /p/cb
    rejects outright while sunsetting, so a QR code of this mint's payRequest
    is a scan whose only outcome is an error."""
    monkeypatch.setattr(settings, "sunset_mint", True)
    response = client.get("/")
    assert response.status_code == 200
    assert "<svg" not in response.text
    assert lnurl_encode(f"http://testserver/.well-known/lnurlp/{settings.username}") not in response.text
    assert "After paying" not in response.text
    # the mint limits describe an amount no new note can be minted for
    assert "Min amount" not in response.text
    assert "Max amount" not in response.text


def test_index_while_sunsetting_says_what_a_holder_can_still_do(client: TestClient, node, monkeypatch):
    monkeypatch.setattr(settings, "sunset_mint", True)
    response = client.get("/")
    assert "no longer issuing notes" in response.text
    assert "melt" in response.text
    # the address stays, because recovering a note at the hosted wallet asks
    # for it alongside the note's secret
    assert f"{settings.username}@testserver" in response.text
    assert "https://wallet.lnurlcash.com" in response.text
    # everything that isn't about minting is untouched
    assert settings.title in response.text
    assert "fakenode" in response.text


def test_index_while_sunsetting_drops_the_onion_pay_block(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "onion_url", ONION)
    assert "Also via Tor" in client.get("/").text
    monkeypatch.setattr(settings, "sunset_mint", True)
    response = client.get("/")
    assert "Also via Tor" not in response.text
    assert ".onion" not in response.text


def test_index_shows_no_sunset_warning_by_default(client: TestClient):
    assert "plans to stop operating" not in client.get("/").text


def test_index_shows_sunset_warning_when_configured(client: TestClient, monkeypatch):
    monkeypatch.setattr(settings, "sunset_date", date(2026, 12, 31))
    response = client.get("/")
    assert "plans to stop operating" in response.text
    assert "2026-12-31" in response.text


def test_index_shows_sunset_warning_even_before_sunset_mint_is_on(client: TestClient, monkeypatch):
    # the whole point is advance warning - a mint can announce the date it
    # intends to sunset well before it actually flips sunset_mint on
    monkeypatch.setattr(settings, "sunset_date", date(2026, 12, 31))
    response = client.get("/")
    assert "plans to stop operating" in response.text
    # still minting normally - the banner alone doesn't disable anything
    assert "<svg" in response.text


def test_docs_serves_swagger_ui_with_no_third_party_assets(client: TestClient):
    response = client.get("/docs")
    assert response.status_code == 200
    assert "/openapi.json" in response.text
    assert "/static/swagger-ui-bundle.js" in response.text
    assert "/static/swagger-ui.css" in response.text
    assert "/favicon.svg" in response.text
    # no CDN references - the whole point of self-hosting (see frontend.py)
    assert "cdn.jsdelivr.net" not in response.text
    assert "fastapi.tiangolo.com" not in response.text


def test_swagger_assets_are_served(client: TestClient):
    js = client.get("/static/swagger-ui-bundle.js")
    assert js.status_code == 200
    assert js.headers["content-type"].startswith("application/javascript")
    css = client.get("/static/swagger-ui.css")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")


def test_openapi_reports_package_version(client: TestClient):
    from lnurl_mint import __version__

    data = client.get("/openapi.json").json()
    assert data["info"]["version"] == __version__
