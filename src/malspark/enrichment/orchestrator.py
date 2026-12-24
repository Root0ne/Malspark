"""Ask the declared enrichment sources and patch a ``MalwareReport`` dict.

The orchestrator is pipeline-side (Python only) — the API worker imports
it. It mutates *and* returns the dict so callers can choose to persist
the new copy without read-modify-write race risk.

The sources are the declared ones (:mod:`malspark.enrichment.declared`), each
ready with its credential: for each indicator kind the report holds a slot
for, the configured sources that answer that kind are asked in their declared
order and the first record is kept.

Idempotent: any domain/IP whose reputation is settled (a record, and no source
before it that did not answer) is skipped. Lookup budgets are enforced per kind
(default 25 each) so a single enrichment never floods the provider quota.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

import httpx

from malspark.core.logger import logger
from malspark.enrichment.declared import (
    AskListener,
    ReadySource,
    SourceAsker,
    ToolCaller,
    annotate_age,
    declared_verdict,
)
from malspark.enrichment.whois_client import WhoisClient, _is_public_ip
from malspark.extractors.attribution import populate_similar_samples
from malspark.extractors.network_extractor import (
    domain_is_corroborated,
    host_is_private_use,
    ip_corroboration_reason,
)

if TYPE_CHECKING:
    from malspark.memory.long_term_memory import MemoryStore

# The report's slot for each indicator kind a post-verdict lookup fills: the
# network list and the field holding the value. ``hash`` and ``url`` have no
# reputation slot in the report, so a source answering only those is asked
# nothing here.
NOT_ASKED_KEY = "enrichment_not_asked"
SLOTS: dict[str, tuple[str, str]] = {"domain": ("domains", "fqdn"), "ip": ("ips", "address")}


def _has_successful_rep(obj: dict[str, Any]) -> bool:
    """True only when a *successful* reputation lookup is already recorded.

    A bare-truthy ``reputation`` (e.g. an empty/failed shell) must NOT short-
    circuit a retry — only a dict carrying a provider ``source`` counts as done.
    """
    rep = obj.get("reputation")
    return isinstance(rep, dict) and bool(rep.get("source"))


# The sources asked about a row that did not answer, on the row itself.
NOT_ANSWERED_KEY = "reputation_not_answered"
# The sources that answered that they hold no record of the row's value.
NO_RECORD_KEY = "reputation_no_record"
# Whether a registry answered the row's ASN question without naming an AS, or
# referred it to a registry that is not asked.
ASN_ASKED_KEY = "asn_asked"


def not_answered(obj: dict[str, Any]) -> list[str]:
    """The keys of the sources that were asked about ``obj`` and did not answer."""
    return _keys(obj, NOT_ANSWERED_KEY)


def no_record(obj: dict[str, Any]) -> list[str]:
    """The keys of the sources that answered that they hold no record of ``obj``."""
    return _keys(obj, NO_RECORD_KEY)


def _keys(obj: dict[str, Any], name: str) -> list[str]:
    held = obj.get(name)
    return [key for key in held if isinstance(key, str)] if isinstance(held, list) else []


def keep_keys(obj: dict[str, Any], name: str, keys: Sequence[str]) -> None:
    """Keep ``keys`` on ``obj`` under ``name``, which is left out where there is none."""
    if keys:
        obj[name] = list(keys)
    else:
        obj.pop(name, None)


def calls_malicious(rep: Any) -> bool:
    """Whether a kept record calls its value malicious.

    The verdict stored with it says so; where none is stored (its source
    declares no threshold, or the record is stale), a count of malicious
    findings above zero does.
    """
    if not isinstance(rep, dict):
        return False
    verdict = rep.get("malicious_verdict")
    if isinstance(verdict, bool):
        return verdict
    count = rep.get("malicious")
    return isinstance(count, int | float) and not isinstance(count, bool) and count > 0


def reputation_settled(obj: dict[str, Any]) -> bool:
    """Whether ``obj`` holds a record and no source is still owed an answer.

    A record of one source never closes a row another source did not answer
    about: what it says of the value is that source's word alone.
    """
    return _has_successful_rep(obj) and not not_answered(obj)


def asn_settled(obj: dict[str, Any]) -> bool:
    """Whether the row's ASN question needs no asking: an AS, or :data:`ASN_ASKED_KEY`."""
    return bool(obj.get("asn") or obj.get(ASN_ASKED_KEY))


def _still_to_ask(obj: dict[str, Any], sources: Sequence[ReadySource]) -> list[ReadySource]:
    """The sources a question about ``obj`` goes to: all without a record, else the unanswered."""
    if not _has_successful_rep(obj):
        return list(sources)
    owed = set(not_answered(obj))
    return [source for source in sources if source.key in owed]


# The fields of a row's earlier reputation a new record keeps where it has
# none of its own: the sandbox context of an IP. A record's ``link`` (the
# neutral field a source declares its permalink under, in its ``record``) is
# its own source's, so it is carried only together with that source, as
# ``link`` and ``link_source`` (:func:`_carry_seeded_context`). A stored row
# seeded before ``link`` holds its permalink under the legacy key
# (``core.legacy_reputation``), whose key names its service, kept as it is.
CARRIED_REPUTATION_FIELDS: tuple[str, ...] = ("hostname", "contacted_ports")
LINK_FIELD = "link"
LINK_SOURCE_FIELD = "link_source"


def _carry_seeded_context(prev: Any, rep: dict[str, Any]) -> None:
    """Preserve the earlier record's context when live enrichment replaces reputation.

    A row's reputation may already hold, for an IP, ``hostname`` /
    ``contacted_ports`` from the sandbox report, and a permalink (``link``).
    The live records are richer but may lack those keys, so they are folded
    forward instead of clobbered. A ``link`` moves only with the source that
    gave it (the earlier record's ``link_source``, else its ``source``), into
    ``link`` and ``link_source``, so it is never read as the new record's
    source's; a link with no source is not carried, and that is logged.
    """
    from malspark.core.legacy_reputation import STORED_REPUTATION_LINK_KEYS

    if not isinstance(prev, dict):
        return
    for key in (*STORED_REPUTATION_LINK_KEYS, *CARRIED_REPUTATION_FIELDS):
        val = prev.get(key)
        if val is not None and rep.get(key) is None:
            rep[key] = val
    link = prev.get(LINK_FIELD)
    if link is None or rep.get(LINK_FIELD) is not None:
        return
    given_by = prev.get(LINK_SOURCE_FIELD) or prev.get("source")
    if not given_by:
        logger.debug("enrichment: an earlier record's link names no source; not carried.")
        return
    rep[LINK_FIELD] = link
    rep[LINK_SOURCE_FIELD] = given_by


# A hidden service is the one name this refuses that the export does not. The
# export publishes a valid Tor address because its own checksum stands in for
# the second source no sandbox can ever give it; no reputation provider can
# resolve one, so asking about it spends quota on a certain "unknown".
_TOR_SUFFIX = ".onion"


def _is_public_fqdn(name: str) -> bool:
    """True for a name a public reputation service can say something about.

    IP literals, single-label names and the special-use suffixes are internal
    infrastructure: sending them to a reputation service leaks the operator's
    naming and costs quota for an answer that is always "unknown". The
    suffixes are the ones the export holds back, read from the one list, so a
    name this pipeline will not publish is not one it posts to somebody else
    either.
    """
    host = name.strip().rstrip(".").lower().strip("[]")
    if not host or ".." in host or "." not in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    return not host.endswith(_TOR_SUFFIX) and not host_is_private_use(host)


async def enrich_malware_report(
    malware_report: dict[str, Any],
    *,
    sources: Sequence[ReadySource] = (),
    max_lookups_per_kind: int = 25,
    http_client: httpx.AsyncClient | None = None,
    tool_caller: ToolCaller | None = None,
    tool_arguments: Callable[[str, str], Mapping[str, str]] | None = None,
    memory_store: MemoryStore | None = None,
    similar_top_k: int = 5,
    on_ask: AskListener | None = None,
    memory_owner: str | None = None,
) -> dict[str, Any]:
    """Populate reputation/asn/geo + attribution.similar_samples in place.

    Returns the (mutated) dict for convenience. Only the ``sources`` that
    are configured (enabled, holding the credential they need) are asked;
    a kind no configured source answers keeps its fields ``None``.
    ``tool_caller`` asks a server source's tool, and ``tool_arguments`` reads
    the argument a server's tool declares for a kind. When ``memory_store``
    is provided, the report's ``attribution.similar_samples`` is also
    populated from the LTM nearest-neighbour search (idempotent — skipped
    when already filled), among ``memory_owner``'s cases, or the unscoped
    ones for ``None`` (``long_term_memory.recall``). ``on_ask`` is told of
    each question just before it is sent, a source's and RDAP's alike. The
    caller is expected to persist the returned dict back to
    ``AnalysisReport.malware_report``.
    """
    network = malware_report.get("network") or {}
    domains = network.get(SLOTS["domain"][0]) or []
    ips = network.get(SLOTS["ip"][0]) or []

    # Attribution always runs (even with no network IOCs) so reports that
    # touched nothing on the wire still get a "you have seen this before"
    # panel from the LTM.
    if memory_store is not None:
        populate_similar_samples(
            malware_report, memory_store, top_k=similar_top_k, owner=memory_owner
        )

    if not (domains or ips):
        logger.info("enrich: no network IOCs in report, skipping reputation lookups.")
        return malware_report

    ready = sorted((s for s in sources if s.configured), key=lambda s: s.source.order)
    put = PutQuestions(on_ask)
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=30.0)
    try:
        asker = SourceAsker(
            client, tool_caller=tool_caller, tool_arguments=tool_arguments, on_ask=put.told
        )
        whois = WhoisClient(client, on_ask=put.told)

        if not ready:
            logger.warning("enrich: no enrichment source configured; reputation fields left null.")

        domains_skipped, domains_unasked = await _enrich_domains(
            domains,
            sources=[s for s in ready if s.answers("domain")],
            asker=asker,
            cap=max_lookups_per_kind,
            put=put,
        )
        ips_unasked = await _enrich_ips(
            ips,
            sources=[s for s in ready if s.answers("ip")],
            asker=asker,
            whois=whois,
            cap=max_lookups_per_kind,
            put=put,
        )
    finally:
        # An enrichment stopped here leaves the earlier statement standing, but
        # for the questions it has asked: the cap did not leave those out.
        _take_the_asked_out(malware_report, put)
        if own_client:
            await client.aclose()

    # What the cap left unasked is stated in the report, not only logged; an
    # enrichment that left none removes an earlier statement (those rows were
    # asked now), so the field is the last enrichment's and never stale.
    unasked = [*domains_unasked, *ips_unasked]
    if unasked:
        malware_report[NOT_ASKED_KEY] = unasked
    else:
        malware_report.pop(NOT_ASKED_KEY, None)

    logger.info(
        "enrich: completed (domains=%d, ips=%d, domains_not_looked_up=%d).",
        len(domains),
        len(ips),
        domains_skipped,
    )
    return malware_report


# A question put about a value: its kind, the value, and what was asked of it.
Question = tuple[str, str, str]


class PutQuestions(set[Question]):
    """The questions an enrichment has sent, each noted as its listener is told of it.

    ``asking`` is the question the next one told belongs to. Stands between
    the askers and ``on_ask`` (``enrichment.declared.AskListener``).
    """

    def __init__(self, on_ask: AskListener | None = None) -> None:
        super().__init__()
        self.asking: Question | None = None
        self._on_ask = on_ask

    def told(self, source: str, host: str, kind: str, server: str) -> Any:
        if self.asking is not None:
            self.add(self.asking)
        return self._on_ask(source, host, kind, server) if self._on_ask is not None else None


def _take_the_asked_out(malware_report: dict[str, Any], put: set[Question]) -> None:
    """Take the questions in ``put`` out of the report's not-asked statement."""
    stated = malware_report.get(NOT_ASKED_KEY)
    if not put or not isinstance(stated, list):
        return
    kept: list[Any] = []
    for row in stated:
        if isinstance(row, dict):
            value = (str(row.get("kind")), str(row.get("value")))
            left = [q for q in row.get("questions") or [] if (*value, str(q)) not in put]
            if not left:
                continue
            row = {**row, "questions": left}
        kept.append(row)
    malware_report[NOT_ASKED_KEY] = kept


async def _ask_reputation(
    row: dict[str, Any],
    sources: Sequence[ReadySource],
    asker: SourceAsker,
    kind: str,
    value: str,
    put: PutQuestions,
) -> None:
    """Keep the first record a source gives, and note what each other source said.

    Which did not answer and which hold no record are kept on the row, also
    where the enrichment is stopped between two sources: the one being asked
    then keeps its earlier state. ``put`` is given the question as it is sent,
    or once a source did not answer because it could not be reached.

    A row that holds a record is asked about only at the sources that owe an
    answer, each of them. The first record replaces the held one, and a later
    one only where it calls the value malicious; nothing replaces a record
    that does (:func:`calls_malicious`), unless it does too. A source that owes
    an answer and is not asked now (no longer in force, not one that can be
    asked, or after the one whose record was kept) stays named.
    """
    had = _has_successful_rep(row)
    asked: set[str] = set()
    silent: list[str] = []
    empty: list[str] = []
    replaced = False
    put.asking = question = (kind, value, "reputation")
    try:
        for source in _still_to_ask(row, sources):
            said = await asker.answer(source, kind, value)
            if said.state == "not_asked":
                continue
            asked.add(source.key)
            if said.state == "not_answered":
                silent.append(source.key)
            elif said.state == "no_record":
                empty.append(source.key)
            if said.record is None:
                continue
            rep = _judged(said.record, source)
            held_malicious = had and calls_malicious(row.get("reputation"))
            if calls_malicious(rep) or not (held_malicious or replaced):
                _keep(row, rep)
                replaced = True
            if not had:
                break
    finally:
        for name, before, now in (
            (NOT_ANSWERED_KEY, not_answered(row), silent),
            (NO_RECORD_KEY, no_record(row), empty),
        ):
            keep_keys(row, name, [*(key for key in before if key not in asked), *now])
        if asked:
            put.add(question)


def _judged(rep: dict[str, Any], source: ReadySource) -> dict[str, Any]:
    """``rep`` with its age and its source's declared verdict (``malicious_when``) on it.

    The verdict is stored with the record, so a reader shows what the source
    called it and does not guess from the figures. Absent where the source
    declares none or the record holds no count it reads: unknown is not "not
    malicious".
    """
    annotate_age(rep, source.source)
    verdict = declared_verdict(rep, source.source)
    if verdict is None:
        rep.pop("malicious_verdict", None)
    else:
        rep["malicious_verdict"] = verdict
    return rep


def _keep(row: dict[str, Any], rep: dict[str, Any]) -> None:
    _carry_seeded_context(row.get("reputation"), rep)
    row["reputation"] = rep
    # Feed verified reputation back into the heuristic suspicion flag so an
    # enriched-malicious indicator is not stuck at is_suspicious=False.
    if rep.get("malicious_verdict") is True:
        row["is_suspicious"] = True


def _reputation_lacking(row: dict[str, Any], sources: Sequence[ReadySource]) -> bool:
    """Whether a source in force still has a question to answer about ``row``."""
    return bool(sources) and bool(_still_to_ask(row, sources))


async def _enrich_domains(
    domains: list[dict[str, Any]],
    *,
    sources: Sequence[ReadySource],
    asker: SourceAsker,
    cap: int,
    put: PutQuestions,
) -> tuple[int, list[dict[str, Any]]]:
    """Ask about the domains; the count left aside, and the rows the cap left unasked.

    ``put`` is given each question as it is sent.
    """
    skipped = 0
    if not sources:
        return skipped, []
    askable: list[dict[str, Any]] = []
    for dom in domains:
        fqdn = dom.get("fqdn")
        if not isinstance(fqdn, str) or not fqdn:
            continue
        if not _is_public_fqdn(fqdn):
            skipped += 1
            continue
        if not domain_is_corroborated(dom.get("source"), dom.get("reputation"), fqdn):
            # A name only the sample's byte image knows. One PE's twenty-five
            # string-derived "domains" held the single enrichment slot for
            # 452 s, and fifteen of them were fragments of longer names.
            skipped += 1
            continue
        if not _reputation_lacking(dom, sources):
            # Already answered: no question is spent on it, so it holds no
            # place under the cap. Skipped after the cap, a stored report's
            # answered rows used to take every place and the rest went unasked.
            continue
        askable.append(dom)
    # The cap is applied to what is still to ask about, not to the raw list:
    # a page of string noise at the front used to spend the whole budget
    # before the first name anything else had seen. A row with no record at
    # all comes before one that only waits for a source that did not answer.
    askable.sort(key=_has_successful_rep)
    for dom in askable[:cap]:
        await _ask_reputation(dom, sources, asker, "domain", str(dom["fqdn"]), put)
    unasked = [
        {"kind": "domain", "value": str(dom["fqdn"]), "questions": ["reputation"], "cap": cap}
        for dom in askable[cap:]
    ]
    _say_over_cap("domain", unasked)
    return skipped, unasked


def _say_over_cap(kind: str, unasked: Sequence[Mapping[str, Any]]) -> None:
    """Log how many rows of ``kind`` the cap left unasked, and how many questions of each sort."""
    if unasked:
        asked_not: dict[str, int] = {}
        for row in unasked:
            for question in row["questions"]:
                asked_not[question] = asked_not.get(question, 0) + 1
        # The log names the cap (a value read from the runtime settings is
        # logged by name only); the report states its value as a fact of the run
        # (``enrichment_not_asked[].cap``).
        logger.warning(
            "enrich: %d %s rows were not asked (questions not asked: %s): the per-kind lookup "
            "cap (enrichment_max_lookups) was reached.",
            len(unasked),
            kind,
            ", ".join(f"{name} x{count}" for name, count in asked_not.items()),
        )


async def _enrich_ips(
    ips: list[dict[str, Any]],
    *,
    sources: Sequence[ReadySource],
    asker: SourceAsker,
    whois: WhoisClient,
    cap: int,
    put: PutQuestions,
) -> list[dict[str, Any]]:
    """Ask about the addresses; the rows the cap left unasked, with the questions not asked.

    ``put`` is given each question as it is sent.
    """
    askable: list[dict[str, Any]] = []
    # A geography no database here can answer is no question left to ask.
    geography = whois.has_geography()
    for ip in ips:
        address = ip.get("address")
        if not isinstance(address, str) or not address:
            continue
        # Pre-filter private/reserved IPs: external providers reject them and
        # they are not real infrastructure — saves API budget and avoids noise.
        if not _is_public_ip(address):
            continue
        if ip_corroboration_reason(address, ip.get("source"), ip.get("reputation")) is None:
            # A run of digits the string sweep read as an address, or one no
            # second source knows. The same answer the domains get, for the
            # same reason: an endpoint only the sample's own byte image knows
            # is not worth a paid lookup, and one live run spent its whole
            # enrichment budget on twenty-five of them.
            continue
        if (
            not _reputation_lacking(ip, sources)
            and asn_settled(ip)
            and (ip.get("geo") or not geography)
        ):
            # Nothing left to look up for it: it holds no place under the cap.
            continue
        askable.append(ip)
    # The cap is applied to what is still to look up, as it is for the
    # domains: a page of string noise at the front used to spend the budget
    # before the first address anything else had seen. A row with no
    # reputation record comes first, then one waiting for a source that did
    # not answer, then one that lacks only its network's facts.
    askable.sort(key=lambda ip: (not _reputation_lacking(ip, sources), _has_successful_rep(ip)))
    for ip in askable[:cap]:
        address = str(ip["address"])
        if _reputation_lacking(ip, sources):
            await _ask_reputation(ip, sources, asker, "ip", address, put)
        if not asn_settled(ip):
            put.asking = ("ip", address, "asn")
            asn = await whois.asn_lookup(address)
            if asn:
                ip["asn"] = asn
            elif address in whois.asn_answered:
                ip[ASN_ASKED_KEY] = True
        if not ip.get("geo"):
            if geography:
                put.add(("ip", address, "geo"))
            geo = whois.geoip(address)
            if geo:
                ip["geo"] = geo
    unasked: list[dict[str, Any]] = []
    for ip in askable[cap:]:
        # Only the questions the row still lacks an answer to: an address that
        # holds its reputation but no ASN is not asked the ASN, not the reputation.
        questions = [
            name
            for name, lacking in (
                ("reputation", _reputation_lacking(ip, sources)),
                ("asn", not asn_settled(ip)),
                ("geo", geography and not ip.get("geo")),
            )
            if lacking
        ]
        unasked.append(
            {"kind": "ip", "value": str(ip["address"]), "questions": questions, "cap": cap}
        )
    _say_over_cap("ip", unasked)
    return unasked
