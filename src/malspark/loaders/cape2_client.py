"""CAPEv2Client — live CAPEv2 REST API sandbox backend.

Part of the CAPEv2 sandbox integration.

Submits samples to a running CAPEv2 instance, polls for completion, and
fetches the full JSON report. The report structure is identical to the
existing fixture JSON schema, so DynamicParser and NetworkParser require
zero changes.

Requirements:
  - httpx: uv add httpx
  - A running CAPEv2 instance reachable from this host.

CAPEv2 API endpoints used:
  POST /apiv2/tasks/create/file/        -- submit a sample file
  GET  /apiv2/tasks/search/sha256/{digest}/ -- the tasks of a file, after a post
                                           whose connection broke
  GET  /apiv2/tasks/view/{id}/          -- check task status
  GET  /apiv2/tasks/get/report/{id}/    -- fetch completed JSON report

Authentication:
  CAPEv2 uses token authentication. Set the API token via the
  SANDBOX__CAPE2__API_TOKEN environment variable or pass it directly:
    CAPEv2Client(base_url="http://cape2-host:8000", api_token="abc123")

Error handling:
  - HTTP errors raise SandboxError with the status code and response body.
  - CAPE's own refusal envelope, ``{"error": true, "error_value": ...}`` sent
    with HTTP 200 (report API disabled, a TLP RED task, no report), raises
    SandboxError with the reason CAPE stated, on every endpoint read.
  - A report is read whole, whatever its size: streamed to an unnamed
    owner-only temporary file and parsed from there, never accumulated in
    memory chunk by chunk. An error answer is read only as far as its message
    quotes.
  - Timeout raises SandboxTimeoutError.
  - Missing httpx raises SandboxNotAvailableError at instantiation.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from malspark.core.logger import logger
from malspark.loaders.sandbox_client import (
    PERMANENT_SERVER_STATUSES,
    SandboxError,
    SandboxNotAvailableError,
    SandboxTimeoutError,
    SubmissionResult,
    report_part,
)

# How much of a response body an error message quotes.
BODY_SHOWN = 200

# The form field CAPE keeps as it came and gives back with the task ("custom
# string to pass over the analysis and the processing/reporting modules"): a
# random text in it tells the task a submission made from every other.
_MARK_FIELD = "custom"
# CAPE's own option string: ``key=value`` entries, the launch arguments among them.
_OPTIONS_FIELD = "options"
# How a form writes a flag that is set, which a task's row states as true.
_FLAG_SET = frozenset({"1", "true", "yes", "on"})

# How far the clocks of a post and of the task it made may stand apart.
_TASK_CLOCK_SLACK = timedelta(seconds=30)
# CAPE writes a task's time in the zone its operator configured and names no
# zone: the offsets from UTC a clock can be set to, and the steps they come in.
_ZONE_STEP = timedelta(minutes=15)
_ZONES_WIDTH = timedelta(hours=14)

# The task states after which CAPE writes no report: its own failure states
# (``lib/cuckoo/common/constants.py``: ``TASK_FAILED_ANALYSIS``,
# ``TASK_FAILED_PROCESSING``, ``TASK_FAILED_REPORTING``, ``TASK_BANNED``) and
# the two names an earlier instance answered with. Waiting on one of them only
# burns the budget: the task will never reach ``reported``.
FAILED_STATES: frozenset[str] = frozenset(
    {"failed", "aborted", "failed_analysis", "failed_processing", "failed_reporting", "banned"}
)


def _entries(value: Any) -> frozenset[str]:
    """The entries of a comma-separated form value or of the list a row states for one."""
    held = value if isinstance(value, list) else str("" if value is None else value).split(",")
    return frozenset(text for one in held if (text := str(one).strip()))


def _states_the_form(row: Mapping[str, Any], form: Mapping[str, str]) -> bool:
    """Whether every field of ``form`` that a task's row states says what was sent.

    An option the row states and the form does not is another value too, also
    where no options were sent: they say how the sample was run.
    """
    for name in {*form, _OPTIONS_FIELD} & row.keys():
        sent, stated = form.get(name, ""), row[name]
        if isinstance(stated, bool):
            if stated is not (sent.strip().lower() in _FLAG_SET):
                return False
        elif _entries(sent) != _entries(stated):
            return False
    return True


def _in_some_zone(added: datetime, earliest: datetime, latest: datetime) -> bool:
    """Whether ``added``, a time without its zone, is between the two UTC times in some zone."""
    # The furthest zone in which it is not before the first bound.
    zone = min((added - earliest) // _ZONE_STEP * _ZONE_STEP, _ZONES_WIDTH)
    return zone >= -_ZONES_WIDTH and added - zone <= latest


def _one_added_between(
    rows: list[dict[str, Any]], earliest: datetime, latest: datetime
) -> str | None:
    """The id of the one task of ``rows`` added between the two UTC times; ``None`` where that
    is not known.

    CAPE states a task's time without its zone: it must fit in UTC or in this
    machine's zone. One that fits in another alone may be an older task, so it
    leaves the answer unknown, as a second that fits and one with no readable
    time do.
    """
    known = {timedelta(), datetime.now(UTC).astimezone().utcoffset() or timedelta()}
    fits: set[str] = set()
    for row in rows:
        try:
            added = datetime.fromisoformat(str(row.get("added_on") or ""))
        except ValueError:
            return None
        if added.tzinfo is not None:
            added = added.astimezone(UTC).replace(tzinfo=None)
        if any(earliest <= added - zone <= latest for zone in known):
            fits.add(str(row["id"]))
        elif _in_some_zone(added, earliest, latest):
            return None
    return fits.pop() if len(fits) == 1 else None


class CAPEv2Client:
    """Live CAPEv2 REST API sandbox client.

    Usage:
        client = CAPEv2Client(
            base_url="http://cape2-host:8000",
            api_token="your_api_token",
        )
        task_id = client.submit("/path/to/malware.exe")
        status = client.wait_for_completion(task_id, timeout_seconds=600)
        result = client.fetch_report(task_id)
        logger.debug("Behavior data: %s", result.report.get("behavior"))

    Args:
        base_url:    CAPEv2 server URL (e.g. "http://localhost:8000").
        api_token:   CAPEv2 REST API authentication token. May be empty
                     for unauthenticated local instances.
        timeout:     Default HTTP request timeout in seconds. Sized for the
                     small JSON status/report calls.
        upload_timeout: Deadline for the sample upload specifically, which is
                     orders of magnitude larger than a status check. Never
                     narrower than ``timeout`` — an operator who raised the
                     global value meant it.
    """

    def __init__(
        self,
        base_url: str,
        api_token: Any = "",
        timeout: int = 30,
        upload_timeout: int = 300,
    ) -> None:
        try:
            import httpx  # noqa: F401
        except ImportError as exc:
            raise SandboxNotAvailableError(
                "httpx is required for CAPEv2Client. Install with: uv add httpx"
            ) from exc

        import httpx

        if hasattr(api_token, "get_secret_value"):
            token_value: str = api_token.get_secret_value()
        else:
            token_value = str(api_token or "")

        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        # How a retried artefact fetch waits; a test hands in its own.
        self._sleep = time.sleep
        # What the job's record says of a task's submission, by the task.
        self._notes: dict[str, str] = {}
        self._upload_timeout = max(int(upload_timeout), int(timeout))
        self._headers: dict[str, str] = {}
        self._token = token_value
        if token_value:
            self._headers["Authorization"] = f"Token {token_value}"

        # Persistent HTTP client for connection reuse across polling cycles
        self._http = httpx.Client(
            base_url=self._base_url,
            headers=self._headers,
            timeout=self._timeout,
        )

    def submit(
        self,
        sample_path: str | Path,
        *,
        package: str | None = None,
        platform: str | None = None,
        machine: str | None = None,
        tags: str | None = None,
        options: str | None = None,
        timeout: int | None = None,
        extra_fields: dict[str, str] | None = None,
        mask: Callable[[str], str] | None = None,
    ) -> str:
        """Submit a sample file to CAPEv2 and return the task ID.

        POST /apiv2/tasks/create/file/

        Every keyword is one of the form fields ``tasks/create/file`` accepts,
        and each is sent only when it is set: an unset field is CAPE choosing
        for itself, which is not the same request as an empty one.

        Args:
            sample_path: Local path to the sample binary.
            package: CAPE analysis package, e.g. ``exe``, ``apk``, ``doc``.
            platform: Guest platform to detonate on, e.g. ``windows``.
            machine: A named guest, when the analysis needs that exact one.
            tags: Comma-separated machine tags CAPE selects a guest by.
            options: CAPE's own ``key=value,key=value`` option string.
            timeout: Detonation budget in seconds, in the guest.
            extra_fields: Any further form fields, sent verbatim.
            mask: Applied to every answer text a failure quotes (a submitted value
                it withholds).

        A post whose connection broke may have made a task, so CAPE's tasks of
        the file are asked before it is posted again (:meth:`_answer_or_task`).
        Each submission carries a random text in ``custom``, which CAPE gives
        back with the task, so its own is known among them; a ``custom`` of
        ``extra_fields`` is sent in its place.

        Returns:
            Task ID string.

        Raises:
            SandboxError: On HTTP or API error.
        """
        path = Path(sample_path)
        if not path.exists():
            raise SandboxError(f"Sample file not found: {path}")

        form: dict[str, str] = {}
        for name, value in (
            ("package", package),
            ("platform", platform),
            ("machine", machine),
            ("tags", tags),
            ("options", options),
            ("timeout", None if timeout is None else str(timeout)),
        ):
            if value:
                form[name] = str(value)
        for name, value in (extra_fields or {}).items():
            if value:
                form[str(name)] = str(value)
        mark = "" if form.get(_MARK_FIELD) else str(uuid.uuid4())
        if mark:
            form[_MARK_FIELD] = mark

        logger.info(
            "CAPEv2Client: submitting '%s' to %s%s",
            path.name,
            self._base_url,
            # The field names only: a value may be a job's launch arguments,
            # which can hold a secret the sample needs.
            f" (fields: {', '.join(sorted(form))})",
        )
        withheld = self._withheld(mask)

        def post() -> Any:
            with open(path, "rb") as f:
                # Its own deadline. The client-wide ``timeout`` is sized for
                # ``GET /apiv2/tasks/view/<id>/`` — a few hundred bytes of JSON
                # — and a sample upload is orders of magnitude larger while
                # competing with whatever the sandbox is already running. On
                # 2026-08-07 that mismatch produced "Submission request failed:
                # timed out" 35 s in, and the run silently lost its sandbox.
                #
                # Never blindly repeated, unlike ``wait_for_completion``: this
                # POST is not idempotent, a request that timed out client-side
                # may still have been accepted, and a blind retry would burn a
                # second detonation slot on a one-VM instance.
                return self._http.post(
                    "/apiv2/tasks/create/file/",
                    data=form,
                    files={"file": (path.name, f, "application/octet-stream")},
                    timeout=self._upload_timeout,
                )

        try:
            response, note = self._answer_or_task(post, path, form, mark)
        except Exception as exc:
            said = mask(str(exc)) if mask else str(exc)
            # The cause is dropped only where its own text could carry a
            # value the mask withholds.
            raise SandboxError(f"Submission request failed: {said}") from (None if mask else exc)
        if isinstance(response, str):
            if note:
                self._notes[response] = note
            return response

        self._raise_for_status(response, "submit", withheld)
        try:
            data = self._payload(response, "submit", withheld)
        except SandboxError as exc:
            if mask is None:
                raise
            raise SandboxError(mask(str(exc))) from None

        # Upstream CAPEv2 wraps the payload as
        # ``{"error": false, "data": {"task_ids": [42]}, ...}``. Older
        # versions returned flat ``{"task_id": 42}`` or ``{"task_ids": [...]}``;
        # we accept either shape to stay compatible with both.
        wrapped = data.get("data")
        inner: dict[str, Any] = wrapped if isinstance(wrapped, dict) else {}
        task_id = (
            data.get("task_id")
            or (data.get("task_ids") or [None])[0]
            or inner.get("task_id")
            or (inner.get("task_ids") or [None])[0]
        )
        if task_id is None:
            raise SandboxError(f"Unexpected submit response: {withheld(str(data))}")

        logger.info("CAPEv2Client: task_id=%s assigned.", task_id)
        self._answered(str(task_id))
        if note:
            self._notes[str(task_id)] = note
        return str(task_id)

    def _answered(self, task_id: str) -> None:
        """Keep ``task_id`` as one a post of this process made."""
        from malspark.providers.sandbox.triage import _answered

        _answered(f"{self._base_url}#{task_id}")

    def submission_note(self, task_id: str) -> str:
        """What the job's record says of how ``task_id`` was submitted; ``""`` for nothing."""
        return self._notes.get(str(task_id), "")

    def _answer_or_task(
        self, post: Callable[[], Any], path: Path, form: Mapping[str, str], mark: str
    ) -> tuple[Any, str]:
        """CAPE's answer to ``post``, or the id of the task a post it did not answer for made;
        and what the job's record says of a second post, ``""`` where there was none.

        The file is sent at most twice. A post no connection was made for sent
        nothing and is made again (``post_until_connected``). One that was sent
        and not answered can have been taken in full: its task is looked up
        (:meth:`_task_of_the_post`) and gone on with, and only where none is
        known to be it is the file posted once more; where the tasks cannot be
        listed, or the job was cancelled, it is not. A task can be listed only
        after the look-up, so the note of a second post always says that CAPE
        may hold two. A task known by its form alone is noted as that.
        """
        import httpx

        from malspark.providers.sandbox.triage import (
            _in_flight,
            never_connected,
            post_until_connected,
            stop_a_cancelled_post,
            wait_to_post_again,
        )
        from malspark.providers.submission import SECOND_SUBMISSION_NOTE, TASK_BY_FORM_NOTE

        with open(path, "rb") as f:
            sha256 = hashlib.file_digest(f, "sha256").hexdigest()
        what = "CAPEv2 submit"
        posted_at = datetime.now(UTC)

        def first_post() -> Any:
            nonlocal posted_at
            posted_at = datetime.now(UTC)
            return post()

        with _in_flight(f"{self._base_url}#{sha256}"):
            try:
                return post_until_connected(first_post, what=what, sleep=self._sleep), ""
            except httpx.TransportError as exc:
                if never_connected(exc):
                    raise
                first = exc
            wait_to_post_again(first, what=what, sleep=self._sleep)
            made, marked = self._task_of_the_post(first, sha256, form, mark, posted_at)
            if made:
                return made, "" if marked else TASK_BY_FORM_NOTE
            stop_a_cancelled_post(what)
            try:
                answer = post()
            except httpx.TransportError as exc:
                wait_to_post_again(exc, what=what, sleep=self._sleep)
                made, marked = self._task_of_the_post(exc, sha256, form, mark, posted_at)
                if made:
                    by_form = "" if marked else f"; {TASK_BY_FORM_NOTE}"
                    return made, f"{SECOND_SUBMISSION_NOTE}{by_form}"
                raise SandboxError(
                    f"{first}; posted once more: {exc}; whether CAPE took the file is unknown"
                ) from exc
        return answer, SECOND_SUBMISSION_NOTE

    def _task_of_the_post(
        self,
        lost: Exception,
        sha256: str,
        form: Mapping[str, str],
        mark: str,
        posted_at: datetime,
    ) -> tuple[str | None, bool]:
        """The task the post of ``form`` that failed with ``lost`` made, ``None`` where none is
        known to be its; and whether it gave the post's ``mark`` back.

        Read from CAPE's tasks of the file (by its SHA-256). The one that gives
        ``mark`` back is the post's, whatever CAPE made of its other fields (it
        picks a package's variant, names an export in the options and tags the
        architecture itself): the first of several, as of a post it answered.
        One that states any other text there is another post's.

        Where a task states no such field, or the operator's options hold it
        (``mark`` is ``""``), one is taken only where every field of the form it
        states agrees (:func:`_states_the_form`) and it is the only such task
        added between ``posted_at`` and now, on CAPE's own clock
        (:func:`_one_added_between`), that no other post was answered with; and
        none is while another post of the same file is in flight.

        Raises where the tasks could not be listed: whether the file was taken
        is then not known.
        """
        from malspark.providers.errors import ArtefactFetchFailed
        from malspark.providers.sandbox.triage import (
            _ANSWERED_SAMPLES,
            _IN_FLIGHT,
            _POSTS_LOCK,
            clock_ahead,
        )

        try:
            response, rows = self._tasks_of(sha256)
        except ArtefactFetchFailed as exc:
            raise SandboxError(
                f"{lost}; CAPE's tasks of the file could not be listed ({exc.cause}), so whether "
                "CAPE took the file is unknown, and it is not posted again"
            ) from exc
        # Read once the tasks are listed: a listing that was waited for can hold
        # one added meanwhile.
        now = datetime.now(UTC)
        rows = [row for row in rows if isinstance(row, dict) and row.get("id") not in (None, "")]
        marked = [str(row["id"]) for row in rows if mark and row.get(_MARK_FIELD) == mark]
        made: str | None
        if marked:
            made = min(marked, key=lambda one: (len(one), one))
        else:
            with _POSTS_LOCK:
                if _IN_FLIGHT[f"{self._base_url}#{sha256}"] > 1:
                    return None, False
                answered = frozenset(_ANSWERED_SAMPLES)
            ahead = clock_ahead(response, now)
            made = _one_added_between(
                [
                    row
                    for row in rows
                    if f"{self._base_url}#{row['id']}" not in answered
                    and _states_the_form(row, form)
                ],
                (posted_at + ahead - _TASK_CLOCK_SLACK).replace(tzinfo=None),
                (now + ahead + _TASK_CLOCK_SLACK).replace(tzinfo=None),
            )
        if made is None:
            return None, False
        self._answered(made)
        logger.info("CAPEv2Client: the unanswered submission is task %s; going on with it.", made)
        return made, bool(marked)

    def _tasks_of(self, sha256: str) -> tuple[Any, list[Any]]:
        """CAPE's tasks of the file with ``sha256``, with the answer that listed them.

        Asked again after a transient failure as an artefact is, a lost
        connection waited out (``with_fetch_retries``); one that lasts, or a
        refusal (the search can be switched off), raises
        ``ArtefactFetchFailed``, never an empty list.
        """
        from malspark.providers.sandbox.triage import (
            ArtefactAttemptFailed,
            status_failure,
            with_fetch_retries,
        )

        def once() -> tuple[Any, list[Any]]:
            response = self._http.get(f"/apiv2/tasks/search/sha256/{sha256}/")
            if int(response.status_code) >= 400:
                raise status_failure(response)
            try:
                data = self._payload(response, "task search", self._withheld())
            except SandboxError as exc:
                raise ArtefactAttemptFailed(str(exc), transient=False) from exc
            rows = data.get("data")
            if rows in (None, ""):
                rows = []
            if not isinstance(rows, list):
                raise ArtefactAttemptFailed("no list of tasks", transient=False)
            return response, rows

        listed: tuple[Any, list[Any]] = with_fetch_retries(
            once,
            artefact="list of the file's tasks",
            what="CAPEv2 submission",
            sleep=self._sleep,
            interval=10.0,
            client=self._http,
        )
        return listed

    def wait_for_completion(
        self,
        task_id: str,
        timeout_seconds: int = 300,
        poll_interval_seconds: int = 10,
    ) -> str:
        """Poll GET /apiv2/tasks/view/{task_id}/ until status is terminal.

        Terminal statuses: "reported" and every state in ``FAILED_STATES``,
        returned the moment the task reaches one. Anything else is waited on.

        Args:
            task_id:                Task ID from submit().
            timeout_seconds:        Maximum wait time in seconds.
            poll_interval_seconds:  Seconds between polls.

        Returns:
            Final task status string.

        Raises:
            SandboxTimeoutError: When timeout_seconds elapses.
            SandboxError:        On a permanent API error (auth, unknown task),
                                 CAPE's ``{"error": true}`` envelope included.
        """
        terminal = {"reported", *FAILED_STATES}

        logger.info(
            "CAPEv2Client: polling task %s (timeout=%ds, interval=%ds).",
            task_id,
            timeout_seconds,
            poll_interval_seconds,
        )

        # A poll failure is not a task failure. This loop exists to wait out a
        # busy sandbox, and the characteristic symptom of a busy CAPE — single
        # VM here, detonations serialised — is a slow or refused API response.
        # Re-raising on the first hiccup meant the retry loop died exactly when
        # it was needed: on 2026-07-29 a 1200s wait ended after 127s with
        # "Poll request failed: timed out", discarding ~18 minutes of budget
        # and silently degrading the run to static-only. Transient errors are
        # now absorbed and the deadline alone decides when to give up.
        last_error: str | None = None
        consecutive_errors = 0
        withheld = self._withheld()
        from malspark.providers.sandbox.triage import PollConnection

        connection = PollConnection(
            f"CAPEv2Client: task {task_id}", time.monotonic() + timeout_seconds
        )

        while time.monotonic() < connection.deadline:
            transient: str | None = None
            status = ""
            try:
                response = self._http.get(f"/apiv2/tasks/view/{task_id}/")
                connection.answered()
                code = int(response.status_code)
                if (code >= 500 and code not in PERMANENT_SERVER_STATUSES) or code == 429:
                    # "Come back later" — a loaded CAPE, not a verdict.
                    transient = f"HTTP {code}: {withheld(response.text)[:120]}"
                else:
                    # Other 4xx are verdicts: a bad token or a deleted task
                    # will still be bad in twenty minutes, so abort rather
                    # than burn the budget; so are 501 and 505, a request the
                    # server can never serve. Propagates past this handler.
                    self._raise_for_status(response, "poll", withheld)
                    # An unparsable or non-object body stays transient, as it
                    # always was; a refusal CAPE states is a verdict.
                    data = response.json()
                    if not isinstance(data, dict):
                        raise ValueError(f"a {type(data).__name__}, not a JSON object")
                    self.raise_for_envelope(data, "poll", withheld)
                    inner = data.get("data")
                    status = str(
                        (inner if isinstance(inner, dict) else {}).get("status", "unknown")
                    )
            except SandboxError:
                raise
            except Exception as exc:
                # Transport-level: timeout, connection reset, unparsable body.
                transient = f"{type(exc).__name__}: {exc}"
                if connection.waited_out(exc):
                    last_error = transient
                    continue

            if transient is not None:
                last_error = transient
                consecutive_errors += 1
                logger.warning(
                    "CAPEv2Client: poll %d for task %s failed transiently (%s); retrying.",
                    consecutive_errors,
                    task_id,
                    transient,
                )
                time.sleep(poll_interval_seconds)
                continue

            if consecutive_errors:
                logger.info(
                    "CAPEv2Client: task %s reachable again after %d failed poll(s).",
                    task_id,
                    consecutive_errors,
                )
                consecutive_errors = 0

            logger.debug("CAPEv2Client: task %s status=%s.", task_id, status)

            if status in terminal:
                log = logger.warning if status in FAILED_STATES else logger.info
                log("CAPEv2Client: task %s -> %s.", task_id, status)
                return str(status)

            time.sleep(poll_interval_seconds)

        suffix = f" Last poll error: {last_error}" if last_error else ""
        raise SandboxTimeoutError(
            f"Task {task_id} did not complete within {timeout_seconds}s.{suffix}"
        )

    def fetch_report(self, task_id: str, poll_interval_seconds: float = 10) -> SubmissionResult:
        """Fetch the full JSON report for a completed task.

        GET /apiv2/tasks/get/report/{task_id}/

        Note: the upstream CAPEv2 route is ``/apiv2/tasks/get/report/<id>/``
        (see ``external/CAPEv2/web/apiv2/urls.py``). Earlier versions of
        this client used ``/apiv2/tasks/report/<id>/`` which always 404'd
        against a real instance.

        A transient failure (5xx, 429, a dropped transport) is asked again as
        the capture's is, within the job's sandbox deadline.

        Args:
            task_id: Task ID from submit().
            poll_interval_seconds: Seconds before the first retry.

        Returns:
            SubmissionResult with the report dict.

        Raises:
            SandboxError: When the report is unavailable, CAPE's
                ``{"error": true}`` envelope included: a refused report is a
                failed fetch with its reason, never a report of nothing.
        """
        logger.info("CAPEv2Client: fetching report for task %s.", task_id)
        # Read whole, as it always was, but streamed to disk first: the
        # download is never held in memory, and the parse reads the file.
        from malspark.providers.sandbox.triage import fetch_report, status_failure

        def once() -> bytes:
            with self._http.stream("GET", f"/apiv2/tasks/get/report/{task_id}/") as response:
                if response.status_code >= 400:
                    # Only as much of the error body as the error quotes: an
                    # error body is no more bounded than a report.
                    said = self._head_of(response)
                    response.close()
                    failure = status_failure(response)
                    failure.error = SandboxError(
                        f"CAPEv2 fetch_report failed (HTTP {response.status_code}): {said}"
                    )
                    raise failure
                return self._spooled_body(response)

        try:
            body: bytes = fetch_report(
                once,
                what=f"CAPEv2Client: task {task_id}",
                sleep=self._sleep,
                interval=float(poll_interval_seconds),
                client=self._http,
            )
            report: dict[str, Any] = self._body_payload(body, "fetch_report", self._withheld())
        except SandboxError:
            raise
        except Exception as exc:
            raise SandboxError(f"Report request failed: {exc}") from exc

        # A real CAPEv2 report nests sample identity under target.file.* —
        # target itself carries only "category" and "file" (empirically
        # confirmed against all 97 reports under data/cape_reports/ on
        # 2026-09-04: none has a flat target.sha256 or target.name, all 97
        # have target.file.sha256 and target.file.name). Reading only the flat
        # shape silently produced an empty sample_sha256/sample_name for every
        # real report — a wrong sha256 here is a wrong sample identity, not a
        # cosmetic gap. The flat read stays as a fallback for a report that
        # genuinely carries it flat (e.g. the simplified fixtures under
        # data/samples/dynamic/).
        target = report.get("target", {})
        file_block = target.get("file") if isinstance(target.get("file"), dict) else {}
        return SubmissionResult(
            task_id=task_id,
            sample_sha256=file_block.get("sha256") or target.get("sha256", ""),
            sample_name=file_block.get("name") or target.get("name", ""),
            status="reported",
            report=report,
            # The one part CAPE's report endpoint answers, as it was read.
            parts=[report_part("report", body)],
        )

    def fetch_pcap(
        self, task_id: str, dest_dir: str | Path, poll_interval_seconds: float = 10
    ) -> str | None:
        """Download the task's raw PCAP into ``dest_dir``; return the local path.

        ``GET /apiv2/tasks/get/pcap/{task_id}/`` streams the libpcap capture of
        the detonation's traffic. The network analyst's local PCAP MCP
        (read_pcap_summary / extract_dns / extract_http) then deep-inspects it
        for beaconing / tunnelling that the structured ``network`` block can't
        express. Returns None when the task has no PCAP (404, or CAPE's own
        refusal envelope). A transient failure (5xx, 429, a dropped transport)
        is asked again, ``poll_interval_seconds`` apart and backed off as the
        status poll is; one that lasts, any other error, or a payload too small
        to be a capture raises ``ArtefactFetchFailed`` naming why — the analyst
        then works from the structured IOCs alone, and the run says so.
        """
        from malspark.providers.errors import PACKET_CAPTURE
        from malspark.providers.sandbox.triage import fetch_artefact, stop_if_cancelled

        stop_if_cancelled(PACKET_CAPTURE)
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        out = dest / f"cape_task_{task_id}.pcap"

        def keep(resp: Any) -> bool:
            # A refusal comes back as CAPE's JSON envelope with HTTP 200;
            # written to disk it would pass the size floor as a capture.
            if "json" in str(resp.headers.get("content-type") or "").lower():
                logger.warning(
                    "CAPEv2Client: no PCAP for task %s: %s",
                    task_id,
                    self._refusal_of(resp.read(), "fetch_pcap", self._withheld()),
                )
                return False
            self._write_capture(resp, out)
            return True

        # Whatever is left of a failed or empty fetch is removed with the
        # answer rather than waiting for a sweep (``fetch_artefact``).
        path = fetch_artefact(
            lambda: self._http.stream("GET", f"/apiv2/tasks/get/pcap/{task_id}/", timeout=120),
            keep,
            out,
            artefact=PACKET_CAPTURE,
            what=f"CAPEv2Client: task {task_id}",
            sleep=self._sleep,
            interval=float(poll_interval_seconds),
            client=self._http,
        )
        if path is not None:
            logger.info(
                "CAPEv2Client: PCAP for task %s -> %s (%d bytes).",
                task_id,
                out,
                out.stat().st_size,
            )
        return path

    @staticmethod
    def _write_capture(resp: Any, out: Path) -> None:
        """Stream a capture to ``out``, owner-only from the first byte.

        0o600 with no link followed (``tools.staging.open_no_follow``:
        ``O_NOFOLLOW``, or on Windows its equivalent): a capture is the whole of
        a detonation's traffic, and writing it at the process umask leaves it
        readable for as long as the download takes. Streamed to disk, never
        held in memory; a partial file is removed by the caller.
        """
        from malspark.tools.staging import open_no_follow

        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        with os.fdopen(open_no_follow(out, flags, 0o600), "wb") as f:
            for chunk in resp.iter_bytes(65536):
                f.write(chunk)

    def close(self) -> None:
        """Close the underlying HTTP client connection pool."""
        self._http.close()

    def __enter__(self) -> CAPEv2Client:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _withheld(self, mask: Callable[[str], str] | None = None) -> Callable[[str], str]:
        """What an answer's text goes through before it is quoted: the API token is taken
        out, and what ``mask`` withholds."""
        from malspark.providers.submission import without_token

        return lambda said: without_token(mask(said) if mask else said, self._token, "Token")

    @staticmethod
    def _raise_for_status(
        response: Any, operation: str, mask: Callable[[str], str] | None = None
    ) -> None:
        """Raise SandboxError for non-2xx responses.

        ``mask`` is applied to the whole body before it is cut, so a value it
        withholds cannot survive as the start of a cut one.
        """
        if response.status_code >= 400:
            body = mask(response.text) if mask else response.text
            raise SandboxError(
                f"CAPEv2 {operation} failed (HTTP {response.status_code}): {body[:BODY_SHOWN]}"
            )

    @classmethod
    def _payload(
        cls, response: Any, operation: str, mask: Callable[[str], str] | None = None
    ) -> dict[str, Any]:
        """The response's JSON object; SandboxError where CAPE refused or sent no object."""
        try:
            data = response.json()
        except ValueError as exc:
            raise SandboxError(f"CAPEv2 {operation} answered no JSON: {exc}") from exc
        cls.raise_for_envelope(data, operation, mask)
        return data  # type: ignore[no-any-return]

    def _head_of(self, response: Any) -> str:
        """The first ``BODY_SHOWN`` characters of a streamed body, the rest never read.

        Read as far past them as the credential's longest form, so one that
        starts before the cut is read whole and taken out before it. That much of the
        end is not shown where the reading stopped: it can hold the start of
        another one, which taking out the first would move into what is shown.
        """
        from malspark.providers.submission import token_forms

        past = max((len(form.encode()) for form in token_forms(self._token, "Token")), default=0)
        wanted = BODY_SHOWN + past
        head = bytearray()
        for chunk in response.iter_bytes(BODY_SHOWN):
            head.extend(chunk)
            if len(head) >= wanted:
                break
        said = self._withheld()(bytes(head[:wanted]).decode("utf-8", errors="replace"))
        if len(head) >= wanted:
            said = said[: max(0, len(said) - past)]
        return said[:BODY_SHOWN]

    @staticmethod
    def _spooled_body(response: Any) -> bytes:
        """A streamed body, written to a temporary file and read back from it.

        The file is unnamed and owner-only (``tempfile.TemporaryFile``: created
        0o600 with ``O_EXCL`` and ``O_NOFOLLOW``, gone when closed), so no
        other process reads a report while it downloads and nothing is left
        behind. No size limit applies: a report is read whole.
        """
        import tempfile

        with tempfile.TemporaryFile() as spool:
            for chunk in response.iter_bytes(65536):
                spool.write(chunk)
            spool.seek(0)
            return spool.read()

    @classmethod
    def _body_payload(
        cls, body: bytes, operation: str, mask: Callable[[str], str] | None = None
    ) -> dict[str, Any]:
        """``_payload`` for a body already read: its JSON object, else a SandboxError."""
        from malspark.core.safe_json import loads

        try:
            # Read at any nesting depth (``core.safe_json``).
            data = loads(body)
        except ValueError as exc:
            raise SandboxError(f"CAPEv2 {operation} answered no JSON: {exc}") from exc
        cls.raise_for_envelope(data, operation, mask)
        return data  # type: ignore[no-any-return]

    @classmethod
    def _refusal_of(
        cls, body: bytes, operation: str, mask: Callable[[str], str] | None = None
    ) -> str:
        """What a JSON body sent where bytes were asked for says, as one reason."""
        try:
            cls.raise_for_envelope(json.loads(body), operation, mask)
        except SandboxError as exc:
            return str(exc)
        except ValueError:
            return f"CAPEv2 {operation} answered an unparsable JSON body"
        return f"CAPEv2 {operation} answered a JSON body instead of the file"

    @staticmethod
    def raise_for_envelope(
        data: Any, operation: str, mask: Callable[[str], str] | None = None
    ) -> None:
        """Raise SandboxError for CAPE's refusal envelope or a body that is no JSON object.

        CAPE answers a refusal with HTTP 200 and ``{"error": true,
        "error_value": "..."}``; the reason it states goes into the error.
        """
        if not isinstance(data, dict):
            raise SandboxError(
                f"CAPEv2 {operation} answered a {type(data).__name__}, not a JSON object"
            )
        if not data.get("error"):
            return
        stated = data.get("error_value") or data.get("message") or data.get("data")
        said = str(stated) if stated else "no reason stated"
        reason = (mask(said) if mask else said)[:BODY_SHOWN]
        raise SandboxError(f"CAPEv2 {operation} refused: {reason}")
