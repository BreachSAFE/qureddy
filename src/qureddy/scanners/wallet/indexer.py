# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Esplora REST client for Bitcoin and Litecoin.

    HTTP exchange -> bounded transcript, even for unusable JSON values
                  -> validated summary -> confirmed facts
                  -> validated page    -> page observations
                  -> invalid page      -> summary only, with a reason

Blockstream's Esplora schema is served by `blockstream.info` and `mempool.space`
alike, so one client covers both plus any self-hosted instance. Point
`QUREDDY_ESPLORA_URL` at your own node to keep the queried account inside your
boundary; that setting replaces the public defaults so a failed lookup stays
inside the boundary instead of falling back to a third party.

Two documented behaviours shape the code:

`GET /address/:address/txs` returns, per Esplora's API.md, "up to 50 mempool
transactions plus the first 25 confirmed transactions", mempool first. A
client-side slice of that array would mix confirmed and unconfirmed history
under one count, so the whole returned page is kept and the two are counted
apart. Deeper history needs the `:last_seen_txid` parameter, which this lane
leaves unused, so coverage is the first page and `truncated` records it.

A probe outcome is data. Without a usable summary, `reachable` is false.
A page failure leaves the separate summary intact. Both carry an error for
the caller to report on the affected rows.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from qureddy.core.logging import get_logger
from qureddy.scanners.wallet.esplora import (
    UNITS_PER_COIN,
    InvalidEsploraResponse,
    address_statistics,
    validate_page,
)

# A third party serves this JSON, so its shape is established by isinstance checks at
# each use rather than by a static type. Naming that here keeps the dynamism at the
# boundary where the bytes arrive, in place of spreading ignores through the readers.
Json = Any

_log = get_logger(__name__)
JsonObject = dict[str, Any]

#: Esplora bases per chain, tried in order. Litecoin is here because
#: litecoinspace.org serves the same Esplora shape, so the reader that walks a
#: Bitcoin page walks a Litecoin page with no second client.
DEFAULT_BASES_BY_CHAIN: dict[str, tuple[str, ...]] = {
    "bitcoin": (
        "https://mempool.space/api",
        "https://blockstream.info/api",
    ),
    "litecoin": ("https://litecoinspace.org/api",),
}
DEFAULT_BASES: tuple[str, ...] = DEFAULT_BASES_BY_CHAIN["bitcoin"]
ESPLORA_URL_ENV = "QUREDDY_ESPLORA_URL"
_USER_AGENT = "qureddy-wallet"
#: Ticker per chain, for the balance label. Both chains divide by 1e8.
TICKER_BY_CHAIN = {"bitcoin": "BTC", "litecoin": "LTC"}
#: Body characters kept in a transcript. Truncation is stated where it applies.
_MAX_BODY_TRACE = 40_000
#: Response bytes read before the lane gives up. The transcript bound applies
#: after the body is already resident, so it caps what is kept and not what is
#: allocated. An indexer is an operator-controlled endpoint and this scanner
#: reads it unauthenticated, so the read itself needs a ceiling. Sized well
#: above the largest page seen from a real Esplora, around 230 KB.
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024

# A compressed SEC1 point is 33 bytes prefixed 02 or 03; uncompressed is 65 prefixed 04.
_COMPRESSED_PREFIXES = ("02", "03")
_COMPRESSED_HEX_LEN = 66
_UNCOMPRESSED_HEX_LEN = 130
_DER_SEQUENCE = 0x30
_DER_MIN_BYTES = 8  # SEQUENCE, length, two INTEGER headers, and a byte of r and s each
_DER_INTEGER = 0x02
_PUSHDATA1 = 0x4C
_MAX_DIRECT_PUSH = 75


@dataclass
class HttpExchange:
    """One HTTP round trip, kept whole so a reader can check the scan after the fact.

    This is the REST lane's equivalent of `openssl s_client -msg`: the request
    line and headers sent, the status line and headers received, the timing, and
    the body that was parsed. It travels as a `ProbeResult` on the evidence, so
    it uses the same structure every subprocess probe in this engine already
    uses.
    """

    method: str
    url: str
    operation: str = ""
    """The call's name where the URL does not carry it, e.g. a JSON-RPC method.

    Every Ethereum call posts to one URL, so without this Rich4's
    `Commands run` panel, which deduplicates on the rendered command, would
    collapse three distinct calls into one line.
    """
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    status: int = 0
    reason: str = ""
    response_headers: dict[str, str] = field(default_factory=dict)
    duration_ms: int = 0
    response_bytes: int = 0
    body_text: str = ""
    error: str = ""

    @property
    def host(self) -> str:
        """Host and port of the endpoint contacted."""
        return urllib.parse.urlsplit(self.url).netloc

    @property
    def path(self) -> str:
        """Request path with its query, as it went on the wire."""
        parts = urllib.parse.urlsplit(self.url)
        return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")

    def transcript(self) -> str:
        """Curl -v shaped: `>` lines sent, `<` lines received, `|` body."""
        lines = [f"* {self.method} {self.url}", f"* Connected to {self.host}"]
        lines.extend((f"> {self.method} {self.path} HTTP/1.1", f"> Host: {self.host}"))
        lines += [f"> {name}: {value}" for name, value in self.request_headers.items()]
        lines.append(">")
        if self.request_body:
            lines.extend(f"| {line}" for line in self.request_body.splitlines())
        if self.error:
            lines.append(f"* FAILED {self.error}")
            return "\n".join(lines)
        lines.append(f"< HTTP/1.1 {self.status} {self.reason}".rstrip())
        lines += [f"< {name}: {value}" for name, value in self.response_headers.items()]
        lines.extend(("<", f"* received {self.response_bytes} bytes in {self.duration_ms}ms"))
        if self.body_text:
            lines.extend(f"| {line}" for line in self.body_text.splitlines())
        return "\n".join(lines)


@dataclass(frozen=True)
class Signature:
    """One ECDSA signature lifted from a spend input. `r` is the reuse key."""

    txid: str
    r: str
    s: str


@dataclass
class ChainFacts:
    """What the ledger reports about one address."""

    reachable: bool = False
    source: str = ""
    error: str = ""
    tx_count: int = 0
    funded_txo_count: int = 0
    spent_txo_count: int = 0
    balance_satoshi: int = 0
    output_scripts: set[str] = field(default_factory=set)
    public_keys: set[str] = field(default_factory=set)
    signatures: list[Signature] = field(default_factory=list)
    chain: str = "bitcoin"
    exchanges: list[HttpExchange] = field(default_factory=list)
    transactions_examined: int = 0
    transactions_confirmed: int = 0
    transactions_mempool: int = 0
    inputs_examined: int = 0
    truncated: bool = False

    @property
    def balance_btc(self) -> str:
        """Confirmed balance in BTC. Mempool movement is excluded."""
        whole, fraction = divmod(self.balance_satoshi, UNITS_PER_COIN)
        return f"{whole}.{fraction:08d}"


def bases(chain: str = "bitcoin") -> tuple[str, ...]:
    """Indexers to try, in order. An explicit override replaces the defaults.

    The override applies to whichever chain is being scanned, so an operator
    pointing at an internal Esplora keeps that account inside their boundary.
    """
    override = os.environ.get(ESPLORA_URL_ENV, "").strip().rstrip("/")
    if override:
        return (override,)
    return DEFAULT_BASES_BY_CHAIN.get(chain, DEFAULT_BASES)


def read_response(response: Any, exchange: HttpExchange) -> bytes | None:
    """Read a response up to the byte ceiling, or refuse it.

    One reader for both lanes, so the ceiling cannot hold on one and not the
    other. `read(limit + 1)` is deliberate: a body that fills the extra byte is
    over the ceiling, which is how a chunked response with no Content-Length is
    caught as well as one that declares its size.

    A refused body returns None and the caller treats it as no answer, so an
    oversized response never reaches the JSON decoder or a chain value.
    """
    raw: bytes = response.read(_MAX_RESPONSE_BYTES + 1)
    exchange.status = getattr(response, "status", 0) or 0
    exchange.reason = getattr(response, "reason", "") or ""
    exchange.response_headers = dict(response.headers.items())
    exchange.response_bytes = len(raw)
    if len(raw) > _MAX_RESPONSE_BYTES:
        exchange.error = (
            f"refused: the response passed {_MAX_RESPONSE_BYTES} bytes, the read ceiling"
        )
        return None
    return raw


def bounded_body(rendered: str) -> str:
    """Keep the body inside the trace bound, and state the bound when it bites.

    A5: a bound that shapes output is named and reported, never applied
    silently. A transcript that prints `received 227802 bytes` and then stops
    mid-object without saying so reads as the whole exchange, and the sha256
    that travels with it covers the shortened text.
    """
    if len(rendered) <= _MAX_BODY_TRACE:
        return rendered
    dropped = len(rendered) - _MAX_BODY_TRACE
    return (
        f"{rendered[:_MAX_BODY_TRACE]}\n"
        f"... body truncated at {_MAX_BODY_TRACE} characters, {dropped} dropped"
    )


def log_exchange(exchange: HttpExchange) -> None:
    """Emit one HTTP round trip to the run log, as the subprocess probes are.

    At -vvv the log carried `cert_probe.fetch.*` for the one openssl call and
    nothing for the REST calls, so the lane that produced most of the findings
    was the quiet one. Every field here is already on the exchange; the
    transcript itself stays on the `ProbeResult`, which is where a reader who
    wants the bytes goes.
    """
    _log.info(
        "wallet.http.complete",
        method=exchange.method,
        url=exchange.url,
        operation=exchange.operation or None,
        status=exchange.status,
        duration_ms=exchange.duration_ms,
        response_bytes=exchange.response_bytes,
        error=exchange.error or None,
    )


def _get_json(url: str, timeout: float, exchanges: list[HttpExchange] | None = None) -> Json:
    """GET one JSON document, recording the whole exchange for the transcript.

    Both the override and the defaults are operator-controlled strings, so the
    scheme is checked before the open: `file:` would otherwise turn an indexer
    setting into a local-file read. Every outcome, including a refused scheme,
    lands on the `HttpExchange` so a reader sees what was attempted.
    """
    headers = {"User-Agent": _USER_AGENT}
    exchange = HttpExchange(method="GET", url=url, request_headers=headers.copy())
    if exchanges is not None:
        exchanges.append(exchange)
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        exchange.error = "refused: the scheme is neither http nor https"
        # This return sits before the try below, so the log call is explicit
        # here. A refused scheme is the outcome an operator most wants in the
        # log, since it means a setting pointed the lane somewhere it may not go.
        log_exchange(exchange)
        return None
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 - scheme checked
    started = time.monotonic()
    try:
        # The scheme gate above runs before this sink and records refused URLs;
        # this scoped waiver documents that the permitted schemes are deliberate.
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310  # noqa: S310
            raw = read_response(response, exchange)
        if raw is None:
            return None
        decoded: Json = json.loads(raw.decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        exchange.status, exchange.error = exc.code, f"HTTP {exc.code}"
        return None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        exchange.error = f"{type(exc).__name__}: {exc}"
        return None
    except ValueError as exc:
        exchange.error = f"the body was not JSON: {exc}"
        return None
    finally:
        exchange.duration_ms = int((time.monotonic() - started) * 1000)
        log_exchange(exchange)
    exchange.body_text = bounded_body(json.dumps(decoded, indent=2))
    return decoded


def parse_der_signature(value: str) -> tuple[str, str] | None:
    """Split a DER ECDSA signature into (r, s). A trailing sighash byte is tolerated."""
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return None
    if len(raw) < _DER_MIN_BYTES or raw[0] != _DER_SEQUENCE or raw[2] != _DER_INTEGER:
        return None
    r_length = raw[3]
    if 4 + r_length + 2 > len(raw) or raw[4 + r_length] != _DER_INTEGER:
        return None
    s_length = raw[5 + r_length]
    r_value = raw[4 : 4 + r_length].lstrip(b"\x00")
    s_value = raw[6 + r_length : 6 + r_length + s_length].lstrip(b"\x00")
    if not r_value or not s_value:
        return None
    return r_value.hex(), s_value.hex()


def script_pushes(script_hex: str) -> list[str]:
    """Data pushes from a scriptSig, covering the opcodes a spend actually uses."""
    try:
        raw = bytes.fromhex(script_hex)
    except ValueError:
        return []
    out: list[str] = []
    index = 0
    while index < len(raw):
        opcode = raw[index]
        index += 1
        if 1 <= opcode <= _MAX_DIRECT_PUSH:
            length = opcode
        elif opcode == _PUSHDATA1 and index < len(raw):
            length, index = raw[index], index + 1
        else:
            # Anything else is script logic; stop rather than mis-read it as data.
            return out
        if index + length > len(raw):
            return out
        out.append(raw[index : index + length].hex())
        index += length
    return out


def looks_like_public_key(value: str) -> bool:
    """True for a SEC1 encoded secp256k1 point in compressed or uncompressed form."""
    compressed = len(value) == _COMPRESSED_HEX_LEN and value[:2] in _COMPRESSED_PREFIXES
    uncompressed = len(value) == _UNCOMPRESSED_HEX_LEN and value[:2] == "04"
    return compressed or uncompressed


def _harvest(transactions: list[JsonObject], address: str, facts: ChainFacts) -> None:
    """Read script classes, published public keys and signatures out of a page."""
    for transaction in transactions:
        _harvest_outputs(transaction, address, facts)
        _harvest_inputs(transaction, address, facts)


def _harvest_outputs(transaction: JsonObject, address: str, facts: ChainFacts) -> None:
    """Record output script classes belonging to the queried address."""
    for output in transaction.get("vout") or []:
        if output.get("scriptpubkey_address") == address and output.get("scriptpubkey_type"):
            facts.output_scripts.add(output["scriptpubkey_type"])


def _harvest_inputs(transaction: JsonObject, address: str, facts: ChainFacts) -> None:
    """Record public keys and signatures from inputs spending this address's outputs."""
    for spend_input in transaction.get("vin", []):
        previous = spend_input.get("prevout") or {}
        if previous.get("scriptpubkey_address") != address:
            continue
        # Only this address's own inputs can carry its signatures.
        facts.inputs_examined += 1
        items = list(spend_input.get("witness") or [])
        items += script_pushes(spend_input.get("scriptsig", "") or "")
        _record_input_items(items, transaction.get("txid", ""), facts)


def _record_input_items(items: list[str], txid: str, facts: ChainFacts) -> None:
    """Classify one input's witness/script pushes without guessing unknown bytes."""
    for item in items:
        if looks_like_public_key(item):
            facts.public_keys.add(item)
            continue
        parsed = parse_der_signature(item)
        if parsed is not None:
            facts.signatures.append(Signature(txid=txid, r=parsed[0], s=parsed[1]))


def fetch(address: str, *, chain: str = "bitcoin", timeout_seconds: float = 12.0) -> ChainFacts:
    """Query the chain lane for one address. Never raises."""
    if not address:
        return ChainFacts(error="no address supplied")
    last_error = "every configured indexer was unreachable"
    # Accumulated across every base, so a run that exhausts them still carries
    # what it attempted. Scoping this inside the loop dropped the transcripts of
    # each failed base and left the C3 not-tested rows with no evidence behind
    # them, which is the opposite of what this module's contract says.
    exchanges: list[HttpExchange] = []
    for base in bases(chain):
        summary = _get_json(f"{base}/address/{address}", timeout_seconds, exchanges)
        if not isinstance(summary, dict) or "chain_stats" not in summary:
            last_error = f"{base} returned no address summary"
            continue
        try:
            facts = _facts_from_summary(summary, base, chain, exchanges)
        except InvalidEsploraResponse as exc:
            last_error = str(exc)
            continue
        transactions = _get_json(f"{base}/address/{address}/txs", timeout_seconds, exchanges)
        _add_transactions(facts, transactions, address)
        return facts
    return ChainFacts(error=last_error, chain=chain, exchanges=exchanges)


def _facts_from_summary(
    summary: JsonObject, base: str, chain: str, exchanges: list[HttpExchange]
) -> ChainFacts:
    """Validate the address summary before publishing any of its values."""
    stats, tx_count, balance = address_statistics(summary, chain)
    return ChainFacts(
        reachable=True,
        source=base,
        tx_count=tx_count,
        funded_txo_count=stats["funded_txo_count"],
        spent_txo_count=stats["spent_txo_count"],
        balance_satoshi=balance,
        chain=chain,
        exchanges=exchanges,
    )


def _add_transactions(facts: ChainFacts, transactions: Json, address: str) -> None:
    """Attach the bounded first transaction page, or record that it was unavailable."""
    if not isinstance(transactions, list):
        facts.error = "address summary only; the transaction page was unavailable"
        return
    try:
        validate_page(transactions)
    except InvalidEsploraResponse as exc:
        facts.error = f"address summary only. {exc}"
        return
    facts.transactions_examined = len(transactions)
    facts.transactions_confirmed = sum(
        1 for tx in transactions if (tx.get("status") or {}).get("confirmed")
    )
    facts.transactions_mempool = facts.transactions_examined - facts.transactions_confirmed
    facts.truncated = facts.tx_count > facts.transactions_examined
    _harvest(transactions, address, facts)
