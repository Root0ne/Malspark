"""Any HTTP sandbox, described rather than coded.

CAPEv2 and Triage each get an adapter because each has a documented API worth
writing against. A lab running something else — a home-grown detonation
service, a vendor appliance, a fork of Cuckoo — has an API too, and it is
almost always the same four calls in a different order with different field
names. This provider is those four calls with the names in settings: where to
POST the sample, where the task id is in the answer, where to poll, which
state values are terminal, where the report is, and (when the report is in no
shape this project already reads) where each channel of it lives.

The poll loop is Triage's, deliberately and by import rather than by copy: the
deadline is checked at the top of every iteration including the rate-limited
branch, ``Retry-After`` is parsed as delta-seconds or an HTTP-date and clamped
to what remains of the budget, and the interval backs off 1.5x to 60 s.
"""

from __future__ import annotations

import json
import time
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from malspark.core.logger import logger
from malspark.providers.base import ProviderProbe, SandboxCapabilities, SandboxProvider
from malspark.providers.errors import PACKET_CAPTURE, ProviderError
from malspark.providers.registry import register_sandbox_provider
from malspark.providers.sandbox.limits import read_capped, stream_to_file_capped
from malspark.providers.sandbox.rest_mapping import compile_mapping
from malspark.providers.sandbox.triage import (
    _BACKOFF_FACTOR,
    _MAX_INTERVAL_SECONDS,
    POLL_TRANSPORT_ERRORS,
    PollConnection,
    _parse_retry_after,
    _safe_path_component,
    fetch_artefact,
    fetch_report,
    never_connected,
    poll_deadline_error,
    poll_failure,
    post_until_connected,
    status_failure,
    stop_if_cancelled,
    url_path_segment,
    wait_after_poll_failure,
    wait_to_post_again,
)
from malspark.providers.submission import (
    SECOND_SUBMISSION_NOTE,
    mask_submitted,
    reraise_masked,
    without_token,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from malspark.core.config import SandboxRestConfig, Settings
    from malspark.core.report_formats import ReportFormat, SignatureScale
    from malspark.providers.sandbox.rest_mapping import CompiledMapping
    from malspark.providers.submission import LaunchArgumentsAnswer, SubmissionOptions
    from malspark.schemas.sandbox_report import SandboxRun


def _fill_task_id(template: str, task_id: str) -> str:
    """Substitute ``{task_id}`` in a path template without ``str.format``.

    Regression (F11): an operator-configured path can carry any other
    ``{...}`` an unrelated tool left behind (a doc example, a copy-pasted
    OpenAPI path parameter); ``str.format`` raises ``KeyError``/``IndexError``
    on those, an uncaught 500 from the probe route and an unwrapped exception
    on the job path rather than a legible ``ProviderError``. A single
    ``replace`` only ever touches the one placeholder this project defines,
    so a stray brace elsewhere in the string passes through untouched.
    """
    return template.replace("{task_id}", task_id)


def _validate_task_id_template(label: str, template: str) -> None:
    """Reject a path template with a brace outside the one placeholder.

    Called once, from ``from_settings``, so a mistyped path fails loudly at
    configuration time rather than mid-job the first time ``_fill_task_id``
    is asked to fill in a real task id.
    """
    if "{" not in template and "}" not in template:
        return
    remainder = template.replace("{task_id}", "")
    if "{" in remainder or "}" in remainder:
        from malspark.providers.errors import ProviderConfigurationError

        raise ProviderConfigurationError(
            f"sandbox.rest.{label} {template!r} has a brace outside the single "
            "{task_id} placeholder"
        )


def _named_host(address: str) -> tuple[str, bytes] | None:
    """The scheme, and the host with its port, ``address`` names; ``None`` for a path.

    Read as the client reads it: it sends a request elsewhere than under its base
    URL only for an address with a scheme and a host. A host that is none (``[``)
    raises ``ValueError``.
    """
    url = httpx.URL(address)
    if not url.is_absolute_url:
        return None
    if not urlsplit(address).hostname:
        raise ValueError("the address names no host")
    return url.scheme, url.netloc


def _validate_base_url(base_url: str) -> None:
    """Reject a base URL the client cannot read, before a path is compared with it."""
    try:
        _named_host(base_url)
    except (ValueError, httpx.InvalidURL) as exc:
        from malspark.providers.errors import ProviderConfigurationError

        raise ProviderConfigurationError(
            "sandbox.rest.base_url cannot be read as an address: write a scheme and a host, "
            "with a port where it needs one"
        ) from exc


def _keeps_the_host(label: str, base_url: str, path: str) -> bool:
    """Whether ``path`` names no other host than the base URL's, whatever its task id is."""
    try:
        own, named = _named_host(base_url), _named_host(path)
        # Any letter makes an address of a path whose scheme holds the task id.
        if _named_host(_fill_task_id(path, "a")) != named:
            return False
        return named is None or label == "submit.path" or named == own
    except (ValueError, httpx.InvalidURL):
        return False


def _validate_path_host(label: str, base_url: str, path: str) -> None:
    """Reject a path that names another host than the base URL's, where the credential goes.

    ``submit.path`` alone may be a whole address: the host the sample goes to
    is then its own, which the run records (``submission_address``).
    """
    if _keeps_the_host(label, base_url, path):
        return
    from malspark.providers.errors import ProviderConfigurationError

    raise ProviderConfigurationError(
        f"sandbox.rest.{label} names another host than sandbox.rest.base_url, or cannot be "
        "read as a path: write a path that starts with /"
    )


@register_sandbox_provider("rest")
class RestSandboxProvider(SandboxProvider):
    """Submit, poll, fetch and (optionally) capture, all from configuration."""

    # What the console calls this provider and says about it, and its test's label.
    choice_label = "Any HTTP sandbox"
    choice_order = 4
    title = "Generic REST API"
    description = "Any sandbox with an HTTP API, described by the paths the next steps fill in."
    probe_label = "Test sandbox API"
    settings_intro = "Where the sandbox API lives and how a request authenticates."

    def __init__(
        self,
        cfg: SandboxRestConfig,
        mapping: CompiledMapping,
        formats: Iterable[ReportFormat] = (),
    ) -> None:
        from malspark.providers.sandbox.readers import sandbox_formats

        self._cfg = cfg
        self._mapping = mapping
        # The registry's formats (``sandbox.report_formats`` over the built-ins,
        # and the registered readers), which name the sandbox a report's
        # lineage sentence states and the scale its signatures are read on.
        self._formats = sandbox_formats(formats)
        # Each declared format's own mapping, compiled once here so a bad path
        # is refused before a job detonates anything.
        self._format_mappings: dict[str, CompiledMapping] = {
            fmt.name: compile_mapping(fmt.mapping)
            for fmt in self._formats
            if getattr(fmt, "mapping", None) is not None
        }
        self._http: httpx.Client | None = None
        # What the job's record says of a task's submission, by the task.
        self._submission_notes: dict[str, str] = {}
        # Instance attributes, not module functions, so a test can drive the
        # clock and the sleeps without patching the stdlib.
        self._sleep = time.sleep
        self._now = time.monotonic
        if not cfg.verify_tls:
            logger.warning("rest sandbox provider: TLS verification is off for %s.", cfg.base_url)

    @classmethod
    def from_settings(cls, cfg: Settings) -> RestSandboxProvider:
        """Compile the mapping here: a bad JSONPath must not reach a job."""
        from malspark.providers.errors import ProviderConfigurationError

        rest = cfg.sandbox.rest
        if not rest.base_url:
            raise ProviderConfigurationError("sandbox.rest.base_url is required")
        _validate_base_url(rest.base_url)
        _validate_task_id_template("status.path", rest.status.path)
        _validate_task_id_template("report.path", rest.report.path)
        if rest.report.pcap_path:
            _validate_task_id_template("report.pcap_path", rest.report.pcap_path)
        for label, path in (
            ("submit.path", rest.submit.path),
            ("status.path", rest.status.path),
            ("report.path", rest.report.path),
            ("report.pcap_path", rest.report.pcap_path),
        ):
            _validate_path_host(label, rest.base_url, path)
        provider = cls(rest, compile_mapping(rest.mapping), cfg.sandbox.report_formats)
        provider._refuse_a_fixture_reader()
        return provider

    def _refuse_a_fixture_reader(self) -> None:
        """Refuse a ``report.format`` whose reader reads only the platform's own fixtures."""
        from malspark.providers.errors import ProviderConfigurationError
        from malspark.providers.sandbox.readers import named_reader_refusal

        refusal = named_reader_refusal(self._reader_id())
        if refusal:
            raise ProviderConfigurationError(f"sandbox.rest.report.format: {refusal}")

    @property
    def capabilities(self) -> SandboxCapabilities:
        return SandboxCapabilities(
            can_submit=True,
            can_poll=True,
            can_fetch_report=True,
            can_fetch_pcap=bool(self._cfg.report.pcap_path),
            accepts_uploaded_report=False,
            provides_tools=False,
            report_format=self._reader_id(),
            degrade_on_failure=True,
            # Only where the operator named the form field the sandbox reads
            # them from; no field named, none can be passed.
            can_pass_launch_arguments=bool(self._cfg.submit.launch_arguments_field),
        )

    def _reader_id(self) -> str:
        """The reader that reads the fetched body: a declared format's, else the one named."""
        from malspark.providers.sandbox.readers import sandbox_format_named

        name = self._cfg.report.format
        fmt = sandbox_format_named(name, self._formats)
        return fmt.reader if fmt is not None and fmt.reader else name

    # ---- plumbing ----------------------------------------------------

    def _auth_headers(self) -> dict[str, str]:
        token = self._cfg.auth.token.get_secret_value()
        if not token:
            return {}
        scheme = self._cfg.auth.scheme.strip()
        return {self._cfg.auth.header: f"{scheme} {token}".strip() if scheme else token}

    def _tls_note(self) -> str:
        return " TLS verification is off." if not self._cfg.verify_tls else ""

    def _get_http(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client(
                base_url=self._cfg.base_url,
                headers=self._auth_headers(),
                timeout=60.0,
                verify=self._cfg.verify_tls,
            )
        return self._http

    def _redact(self, text: str) -> str:
        """Strip the credential out of a body a server chose to echo back.

        A misbehaving or misconfigured sandbox can reflect the request it
        received (the header line, or just the token) into an error body;
        that body is truncated and folded into a ``ProviderError`` message
        below, which can reach a log. Never let the secret ride along.
        """
        return without_token(
            text, self._cfg.auth.token.get_secret_value(), self._cfg.auth.scheme.strip()
        )

    def _raise_for_status(
        self, response: httpx.Response, operation: str, arguments: str = ""
    ) -> None:
        if response.status_code >= 400:
            body = self._quoted(response.text, arguments)
            raise ProviderError(f"Sandbox {operation} failed (HTTP {response.status_code}): {body}")

    def _quoted(self, text: str, arguments: str = "") -> str:
        """The head of an answer's text as a failure quotes it.

        The credential and the submitted arguments are withheld from the whole
        text before it is cut, so no part of either survives as the start of a
        cut one.
        """
        return self._redact(mask_submitted(text, arguments))[:200]

    def _select_one(self, expression: str, payload: Any, what: str, arguments: str = "") -> str:
        """One scalar out of a response, or a failure that names the path.

        A null or an empty text is no value: the failure quotes the answer,
        where a sandbox that refused says why.
        """
        import jsonpath_rfc9535

        try:
            found = [node.value for node in jsonpath_rfc9535.compile(expression).finditer(payload)]
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(f"{what}: {expression!r} is not a usable JSONPath ({exc})") from exc
        if not found:
            raise ProviderError(f"{what}: {expression!r} matched nothing in the response")
        value = found[0]
        if value is None or (isinstance(value, str) and not value.strip()):
            said = self._quoted(json.dumps(payload, ensure_ascii=False, default=str), arguments)
            raise ProviderError(f"{what}: {expression!r} holds no value in the response: {said}")
        if isinstance(value, (dict, list)):
            raise ProviderError(
                f"{what}: {expression!r} matched a {type(value).__name__}, not a value"
            )
        return str(value)

    # ---- the four calls ----------------------------------------------

    def submission_address(self) -> str | None:
        """The host ``submit.path`` reaches on the base URL, merged as httpx merges them.

        An absolute ``submit.path`` names its own host, which is where the
        sample goes; it is stated, not refused.
        """
        from malspark.providers.base import requested_host

        return requested_host(self._cfg.base_url, self._cfg.submit.path)

    def launch_arguments_answer(
        self, arguments: str, *, sample_path: str | Path | None = None
    ) -> LaunchArgumentsAnswer:
        """Honoured where the operator named the field, which is then the way they are sent."""
        from malspark.providers.submission import LaunchArgumentsAnswer, cannot_pass

        field_name = self._cfg.submit.launch_arguments_field
        if not field_name:
            return cannot_pass(self.id)
        return LaunchArgumentsAnswer(honoured=True, via=f"the multipart field {field_name!r}")

    def submit(self, sample_path: str | Path, *, options: SubmissionOptions | None = None) -> str:
        path = Path(sample_path)
        files: dict[str, Any] = {
            self._cfg.submit.file_field: (path.name, path.read_bytes(), "application/octet-stream")
        }
        # Both maps ride along verbatim as extra multipart fields; a
        # ``submit_fields`` entry wins a name collision, since it is the one an
        # operator reaches for when tuning a single submission.
        for name, value in self._cfg.submit.extra_fields.items():
            files[name] = (None, value)
        for name, value in self._cfg.submit.submit_fields.items():
            files[name] = (None, value)
        # The job's launch arguments, verbatim, under the field the operator
        # declared for them (a config where it collides with another field is
        # refused at validation, ``RestSubmitConfig``).
        field_name = self._cfg.submit.launch_arguments_field
        if options is not None and options.launch_arguments and field_name:
            files[field_name] = (None, options.launch_arguments)
        arguments = options.launch_arguments if options is not None else ""

        def post() -> httpx.Response:
            return self._get_http().request(
                self._cfg.submit.method, self._cfg.submit.path, files=files
            )

        try:
            response, note = self._posted(post)
            self._raise_for_status(response, "submit", arguments)
            task_id = self._select_one(
                self._cfg.submit.task_id_path, response.json(), "task id", arguments
            )
            if note:
                self._submission_notes[task_id] = note
            return task_id
        except Exception as exc:  # noqa: BLE001 — re-raised, masked where it holds the arguments
            reraise_masked(exc, options)

    def _posted(self, post: Callable[[], httpx.Response]) -> tuple[httpx.Response, str]:
        """The sandbox's answer to ``post``, and what the job's record says of a second post.

        A post no connection was made for sent nothing and is made again
        (``post_until_connected``). A connection that broke on a post says
        nothing of whether the sandbox took the file, and no call these
        settings declare lists a sandbox's tasks: the file is posted once more,
        and the note says that a second task of it may exist. A post that was
        sent and only not answered in time is not repeated: the sandbox was
        there, and may still be at work on it.
        """
        what = "Sandbox submit"
        try:
            return post_until_connected(post, what=what, sleep=self._sleep), ""
        except (httpx.NetworkError, httpx.RemoteProtocolError) as exc:
            if never_connected(exc):
                raise
            first = exc
        wait_to_post_again(first, what=what, sleep=self._sleep)
        try:
            answer = post_until_connected(post, what=what, sleep=self._sleep)
        except httpx.TransportError as exc:
            raise ProviderError(
                f"Sandbox submit failed: {first}; posted once more: {exc}; whether the sandbox "
                "took the file is unknown"
            ) from exc
        return answer, SECOND_SUBMISSION_NOTE

    def submission_note(self, task_id: str) -> str:
        """That a second task of the sample may exist, where it was posted a second time."""
        return self._submission_notes.get(str(task_id), "")

    def wait_for_completion(
        self,
        task_id: str,
        timeout_seconds: int | None = None,
        poll_interval_seconds: int | None = None,
    ) -> str:
        interval = float(poll_interval_seconds or self._cfg.poll_interval_seconds)
        budget = float(
            timeout_seconds if timeout_seconds is not None else self._cfg.timeout_seconds
        )
        http = self._get_http()
        # The task id came back from the sandbox's own submit response and is
        # sent as that id: encoded as one path segment, so a payload shaped
        # like a path traversal stays inside it.
        url = _fill_task_id(self._cfg.status.path, url_path_segment(str(task_id)))
        done = {v.lower() for v in self._cfg.status.done_values}
        failed = {v.lower() for v in self._cfg.status.failed_values}
        what = f"Sandbox task {task_id}"
        last_error = ""
        connection = PollConnection(what, self._now() + budget)
        while True:
            # Checked at the top of every iteration, including the rate-limit
            # branch: a server that keeps answering 429 past the deadline must
            # raise rather than loop forever.
            if self._now() >= connection.deadline:
                raise poll_deadline_error(what, budget, last_error)
            # A poll that failed in transit, or a 5xx, is the sandbox busy and
            # not a verdict: waited out to the deadline, as Triage's is.
            try:
                response = http.get(url)
            except POLL_TRANSPORT_ERRORS as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if connection.waited_out(exc):
                    continue
                interval = wait_after_poll_failure(
                    self._sleep, self._now, interval, connection.deadline, what, last_error
                )
                continue
            connection.answered()
            if response.status_code in (429, 503):
                retry_after = response.headers.get("Retry-After")
                parsed = _parse_retry_after(retry_after, self._now()) if retry_after else None
                # A sustained ``Retry-After: 0`` (or a negative/expired
                # HTTP-date) must not spin the loop: floor the wait at the
                # current backoff interval whenever the header does not ask
                # for a positive wait, the same as when it is absent.
                honoured = parsed is not None and parsed > 0
                wait_seconds: float = parsed if parsed is not None and honoured else interval
                clamped = min(
                    wait_seconds, _MAX_INTERVAL_SECONDS, connection.deadline - self._now()
                )
                if clamped > 0:
                    self._sleep(clamped)
                if not honoured:
                    interval = min(interval * _BACKOFF_FACTOR, _MAX_INTERVAL_SECONDS)
                continue
            failure = poll_failure(response)
            if failure is None:
                self._raise_for_status(response, "status check")
                try:
                    payload = response.json()
                except ValueError as exc:
                    failure = f"an unparsable status body ({exc})"
            if failure is not None:
                last_error = failure
                interval = wait_after_poll_failure(
                    self._sleep, self._now, interval, connection.deadline, what, last_error
                )
                continue
            state = self._select_one(self._cfg.status.state_path, payload, "status").lower()
            if state in done:
                return "reported"
            if state in failed:
                return "failed"
            self._sleep(interval)
            interval = min(interval * _BACKOFF_FACTOR, _MAX_INTERVAL_SECONDS)

    def signature_scale(
        self, run: SandboxRun, formats: Iterable[ReportFormat] | None = None
    ) -> SignatureScale | None:
        """The scale the report's format declares; where no format declares the
        report's reader (the mapping reader's), the scale these settings declare,
        else the reader's own."""
        from malspark.core.report_formats import format_named

        if self._cfg.report.format in self._format_mappings:
            # A declared format read through its own mapping: its own scale.
            return run.report.signature_scale
        found = format_named(run.report.source_format, formats)
        if found is not None:
            return found.signature_scale
        return self._cfg.report.signature_scale() or run.report.signature_scale

    def fetch(self, task_id: str) -> SandboxRun:
        from malspark.loaders.sandbox_client import report_part
        from malspark.providers.errors import ProviderConfigurationError
        from malspark.providers.sandbox.readers import (
            mapping_refusal,
            required_reader,
            run_facts_of,
            sandbox_format_named,
        )
        from malspark.schemas.sandbox_report import SandboxRun

        # Streamed rather than fetched whole: a report is the one
        # body a sandbox legitimately sends by the hundreds of megabytes, and
        # this is the only place the size of the answer is the remote end's
        # choice alone.
        http = self._get_http()
        url = _fill_task_id(self._cfg.report.path, url_path_segment(str(task_id)))

        def once() -> bytes:
            with http.stream("GET", url) as response:
                if response.status_code >= 400:
                    response.read()
                    failure = status_failure(response)
                    try:
                        self._raise_for_status(response, "report fetch")
                    except ProviderError as exc:
                        failure.error = exc
                    raise failure
                return read_capped(response, what="The sandbox report")

        body: bytes = fetch_report(
            once,
            what=f"Sandbox task {task_id}",
            sleep=self._sleep,
            interval=float(self._cfg.poll_interval_seconds),
            client=http,
        )
        from malspark.core.safe_json import loads

        try:
            # Read at any nesting depth (``core.safe_json``).
            payload = loads(body)
        except ValueError as exc:
            raise ProviderError("Sandbox report is not valid JSON.") from exc
        if not isinstance(payload, dict):
            raise ProviderError("Sandbox report is not a JSON object.")

        # ``report.format`` names a declared format or a registered reader. A
        # declared format is read as the report-upload provider reads it: by
        # its reader, through its own mapping where it declares one, on its
        # own scale. Otherwise the reader it names reads the body, the mapping
        # reader through ``sandbox.rest.mapping`` with the scale these
        # settings declare.
        name = self._cfg.report.format
        fmt = sandbox_format_named(name, self._formats)
        self._refuse_a_fixture_reader()
        refusal = mapping_refusal(fmt)
        if refusal:
            raise ProviderConfigurationError(refusal)
        own = self._format_mappings.get(name)
        reader = required_reader(self._reader_id())
        report = reader.read(
            payload,
            provider=self.id,
            task_id=str(task_id),
            fmt=fmt,
            mapping=own if own is not None else self._mapping,
            signature_scale=None if own is not None else self._cfg.report.signature_scale(),
        )
        return SandboxRun(
            task_id=str(task_id),
            sample_sha256=report.target.sha256,
            sample_name=report.target.name,
            status="reported",
            report=report,
            raw=payload,
            # The one body the report path answers, as it was read.
            report_parts=[report_part("report", body)],
            # Read as the format this job declares, where it declares one.
            run_facts=run_facts_of(reader, payload, fmt),
        )

    def detonation_facts(self, run: SandboxRun) -> dict[str, Any] | None:
        """What the report's reader reads of its run, and the report as fetched.

        The sandbox ran the sample.
        """
        from malspark.providers.detonation import report_facts

        return report_facts(run, detonated=True)

    def fetch_pcap(self, task_id: str, dest_dir: str | Path) -> str | None:
        if not self._cfg.report.pcap_path:
            return None
        stop_if_cancelled(PACKET_CAPTURE)
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        safe = _safe_path_component(str(task_id))
        out = dest / f"rest_{safe}.pcap"
        url = _fill_task_id(self._cfg.report.pcap_path, url_path_segment(str(task_id)))
        http = self._get_http()

        def keep(response: httpx.Response) -> bool:
            # A capture past the cap fails this fetch rather than filling the disk.
            stream_to_file_capped(response, out, what="The sandbox capture")
            return True

        # Never a hard failure of the run, as for every sandbox: a transient
        # failure is asked again, a lasting one or an empty file is said
        # (``ArtefactFetchFailed``), and the bytes go with the answer.
        return fetch_artefact(
            lambda: http.stream("GET", url),
            keep,
            out,
            artefact=PACKET_CAPTURE,
            what=f"Sandbox task {task_id}",
            sleep=self._sleep,
            interval=float(self._cfg.poll_interval_seconds),
            client=http,
        )

    async def probe(self) -> ProviderProbe:
        """Ask the status endpoint about a task that does not exist.

        Any HTTP answer proves the URL resolves and the credential was
        accepted or rejected legibly — a 404 for a fake task is a *pass*, and
        the detail says so, because the alternative is asking an operator to
        detonate something to find out whether their base URL is right.
        """
        t0 = time.perf_counter()
        if not self._cfg.base_url:
            return ProviderProbe(ok=False, detail="no base URL configured")
        url = _fill_task_id(self._cfg.status.path, "probe")
        try:
            # Joined by the client, as the job's requests are.
            async with httpx.AsyncClient(
                base_url=self._cfg.base_url, timeout=10.0, verify=self._cfg.verify_tls
            ) as client:
                response = await client.get(url, headers=self._auth_headers())
        except httpx.HTTPError as exc:
            from malspark.core.settings_overrides import redact_url

            return ProviderProbe(
                ok=False,
                detail=redact_url(f"{type(exc).__name__}: {exc}") + self._tls_note(),
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )
        ok = response.status_code not in (401, 403)
        detail = f"reachable, status endpoint answered {response.status_code} for a fake task"
        if not ok:
            detail = f"HTTP {response.status_code}: the credential was refused"
        return ProviderProbe(
            ok=ok,
            detail=detail + self._tls_note(),
            latency_ms=int((time.perf_counter() - t0) * 1000),
        )

    def close(self) -> None:
        client, self._http = self._http, None
        if client is not None:
            with suppress(Exception):
                client.close()
        logger.debug("rest sandbox provider closed.")
