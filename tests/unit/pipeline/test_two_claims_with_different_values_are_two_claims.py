"""What identifies a claim is every distinguishing value it names, read in one place.

Two claims that name different hosts, URLs, paths, names or addresses are two
claims, whatever share of their words is the same: neither a revision nor a
validation retry puts one in the other's place. A value the analyst corrects
in a claim it still writes is a correction, and the corrected claim stands
once.

Every host, address, path and sentence here is made up for the test.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.agents.base_agent import read_claim_blocks
from malspark.pipeline.claim_drops import (
    _stated_decimals,
    _written_in,
    claim_identity,
    claim_values,
    dropped_claims,
    dropped_values,
    measured_values,
    subject_values,
)
from malspark.pipeline.retry_merge import merge_retry
from malspark.pipeline.revision_merge import Rewritings, merge_revision, rewritten_in
from malspark.schemas.isr_models import AgentISR
from tests.linear_cost import assert_scales, assert_scales_grown, calls


def _block(sentence: str, number: int | None = None, technique: str = "NONE") -> str:
    head = "CLAIM:" if number is None else f"CLAIM {number}:"
    return f"{head} {sentence}\nEVIDENCE: [ev_0001]\nCONFIDENCE: 0.8\nTECHNIQUE: {technique}\n---\n"


def _isr(text: str) -> AgentISR:
    isr = AgentISR(agent_id="static", domain="static", claims=read_claim_blocks(text).claims)
    isr.note_answer_text(text)
    return isr


def _merged(in_force: str, answer: str) -> tuple[Any, list[str]]:
    merge = merge_revision(_isr(in_force), _isr(answer), answer, 1)
    stands = merge.merged if merge.merged is not None else _isr(answer)
    return merge, [c.claim for c in stands.claims]


ONE = "The sample beacons to one.example.net over HTTP every ten minutes."
TWO = "The sample beacons to two.example.net over HTTP every ten minutes."
OTHER = "The routine at 0x40cf14 decrypts the resource section."
HASHED = "The dropper carries a payload whose digest is {} in its resources."


class TestTheOneReader:
    def test_it_reads_hosts_urls_paths_and_names(self) -> None:
        sentence = (
            "It fetches http://one.example.net/a/b.bin, writes C:\\Users\\Public\\drop.exe, "
            "reads /etc/cron.d/job and creates the mutex `Qx7Camp`."
        )

        values = set(subject_values(sentence))

        assert "http://one.example.net/a/b.bin" in values
        assert "c:\\users\\public\\drop.exe" in values
        assert "/etc/cron.d/job" in values
        assert "qx7camp" in values
        assert values <= claim_values(sentence)

    @pytest.mark.parametrize(
        ("written", "same"),
        [
            ("C:/Users/Public/drop.exe", "C:\\Users\\Public\\drop.exe"),
            ('"C:/Program Files/My Tools/a.exe"', '"C:\\Program Files\\My Tools\\a.exe"'),
            ("HKLM:\\Software\\Vendor", "HKEY_LOCAL_MACHINE\\Software\\Vendor"),
            ('"HKCU:\\Control Panel\\Desktop"', '"HKCU\\Control Panel\\Desktop"'),
        ],
    )
    def test_a_path_is_one_value_in_either_spelling(self, written: str, same: str) -> None:
        for here, there in ((written, same), (same, written)):
            held = _isr(_block(f"The loader reads {here} at start."))
            value = here.strip('"').casefold()

            assert value in subject_values(held.claims[0].claim)
            assert dropped_claims(held, _isr(_block(f"It opens {there}."))) == []
            ((_claim, missing),) = dropped_claims(held, _isr(_block("It opens a file.")))
            assert [gone.casefold() for gone in missing] == [value]

    def test_a_slash_after_a_scheme_or_a_word_opens_no_drive(self) -> None:
        assert subject_values("It speaks x://one and reads the abc:/d part.") == {}

    def test_a_defanged_host_is_the_host(self) -> None:
        assert claim_values("It contacts one[.]example[.]net.") == claim_values(
            "It contacts one.example.net."
        )

    def test_a_host_tells_claims_apart_and_measures_no_restatement(self) -> None:
        assert "one.example.net" in subject_values(ONE)
        assert "one.example.net" not in measured_values(ONE)

    def test_a_whole_hash_and_a_bare_file_name_are_values(self) -> None:
        for digits in (32, 40, 56, 64, 96, 128):
            digest = "a1" * (digits // 2)
            assert digest in subject_values(HASHED.format(digest))
            assert digest + "a" not in subject_values(HASHED.format(digest + "a"))
        assert "one.exe" in subject_values("The loader starts one.exe.")
        assert subject_values("The loader starts e.g. another process.") == {}

    def test_a_longer_host_does_not_state_a_shorter_one(self) -> None:
        first = _isr(_block("It contacts b.example.com."))

        for other in ("It contacts a.b.example.com.", "It contacts b.example.com.test."):
            ((_claim, missing),) = dropped_claims(first, _isr(_block(other)))
            assert missing == ("b.example.com",)

    def test_a_long_run_of_path_and_host_marks_is_read_in_linear_time(self) -> None:
        # Past the cache: one text's reading is kept, and only the first costs.
        read = claim_identity.__wrapped__
        pieces = ("/a", "a.", "C:\\", "C:/", "HKLM:\\", "%a%", "http://", "\\\\a\\", "/a.b ")
        for piece in (*pieces, "a.exe ", "a1"):
            assert_scales_grown(lambda n, piece=piece: piece * n, 4_000, read)  # type: ignore[misc]


class TestARevisionByStatement:
    def test_a_block_that_writes_another_claim_in_force_leaves_this_one(self) -> None:
        merge, claims = _merged(_block(ONE) + _block(TWO), _block(TWO))

        assert claims == [ONE, TWO]
        assert merge.replaced == (2,) and merge.beside == () and merge.corrected == ()

    def test_a_block_that_names_all_a_claim_is_about_replaces_it(self) -> None:
        more = ONE.replace("every ten minutes", "every ten minutes from svc.exe")

        merge, claims = _merged(_block(ONE) + _block(OTHER), _block(more) + _block(OTHER))

        assert claims == [more, OTHER]
        assert merge.beside == ()

    def test_a_block_that_names_two_values_for_one_leaves_the_claim_beside(self) -> None:
        two_for_one = ONE.replace("one.example.net", "two.example.net and three.example.net")

        merge, claims = _merged(_block(ONE) + _block(OTHER), _block(two_for_one) + _block(OTHER))

        assert claims == [ONE, OTHER, two_for_one]
        assert merge.corrected == ()
        assert [(n, left) for n, _s, _now, left in merge.beside] == [(1, ("one.example.net",))]

    def test_a_value_of_another_kind_corrects_nothing(self) -> None:
        moved = ONE.replace("one.example.net", "svc.exe")

        merge, claims = _merged(_block(ONE) + _block(OTHER), _block(moved) + _block(OTHER))

        assert ONE in claims and moved in claims
        assert merge.corrected == ()

    def test_a_claim_split_over_two_blocks_is_replaced(self) -> None:
        both = ONE.replace("one.example.net", "one.example.net and two.example.net")

        _merge, claims = _merged(_block(both) + _block(OTHER), _block(ONE) + _block(TWO))

        assert sorted(claims) == sorted([ONE, TWO, OTHER])

    def test_a_value_no_block_states_keeps_the_claim_beside(self) -> None:
        both = ONE.replace("one.example.net", "one.example.net and two.example.net")

        merge, claims = _merged(_block(both) + _block(OTHER), _block(ONE))

        assert both in claims and ONE in claims
        assert [(n, left) for n, _s, _now, left in merge.beside] == [(1, ("two.example.net",))]

    def test_a_claim_about_a_number_alone_is_replaced_by_its_new_wording(self) -> None:
        old = "The sample sleeps for 600 seconds before every request."
        new = old.replace("600", "300")

        merge, claims = _merged(_block(old) + _block(OTHER), _block(new) + _block(OTHER))

        assert claims == [new, OTHER] and merge.beside == ()

    def test_another_claim_about_a_number_leaves_it_in_force(self) -> None:
        old = "The sample sleeps for 600 seconds before every request."
        new = "The archive holds 600 files."

        _merge, claims = _merged(_block(old) + _block(OTHER), _block(new) + _block(OTHER))

        assert claims == [old, OTHER, new]

    def test_two_claims_about_two_files_or_two_hashes_are_two(self) -> None:
        for shape, values in (
            ("The loader starts {} from the user's own folder.", ("one.exe", "two.exe")),
            (HASHED, ("a1" * 32, "b2" * 32)),
        ):
            first, second = (shape.format(value) for value in values)

            _merge, claims = _merged(_block(first) + _block(second), _block(second))

            assert claims == [first, second]

    def test_each_of_two_sibling_claims_is_replaced_by_its_own_block(self) -> None:
        answer = _block(TWO.replace("ten", "twenty")) + _block(ONE.replace("ten", "twenty"))

        _merge, claims = _merged(_block(ONE) + _block(TWO), answer)

        assert sorted(claims) == sorted(c.replace("ten", "twenty") for c in (ONE, TWO))

    def test_one_sibling_written_again_leaves_the_other_in_force(self) -> None:
        again = ONE.replace("over HTTP every", "with HTTP requests every")

        _merge, claims = _merged(_block(ONE) + _block(TWO), _block(again))

        assert sorted(claims) == sorted([again, TWO])


class TestACorrectionStandsOnce:
    def test_a_corrected_number_on_the_same_host_replaces_the_claim(self) -> None:
        old = "The sample beacons to one.example.net on port 8080 every 600 seconds."
        new = "The sample beacons to one.example.net on port 8443 every 600 seconds."

        merge, claims = _merged(_block(old) + _block(OTHER), _block(new) + _block(OTHER))

        assert claims.count(new) == 1 and old not in claims
        assert merge.beside == ()

    def test_a_corrected_host_under_the_claim_s_number_replaces_it(self) -> None:
        _merge, claims = _merged(
            _block(ONE, 1) + _block(OTHER, 2), _block(TWO, 1) + _block(OTHER, 2)
        )

        assert claims == [TWO, OTHER]

    def test_a_corrected_host_with_no_number_replaces_the_claim_and_is_recorded(self) -> None:
        merge, claims = _merged(_block(ONE) + _block(OTHER), _block(TWO) + _block(OTHER))

        assert claims == [TWO, OTHER]
        assert merge.corrected == ((1, ONE, 1, ("one.example.net",), ("two.example.net",)),)
        (said,) = [s for s in merge.sentences("static", 1) if "corrects claim 1" in s]
        assert said.endswith("one[.]example[.]net -> two[.]example[.]net.")

    def test_a_correction_is_recorded_where_the_old_value_stands_in_another_claim(self) -> None:
        both = "The configuration holds one.example.net and three.example.net."

        merge, claims = _merged(_block(ONE) + _block(both), _block(TWO) + _block(both))

        assert claims == [TWO, both]
        assert [row[0] for row in merge.corrected] == [1]

    def test_a_number_of_another_sentence_corrects_none(self) -> None:
        # Both name the routine, and the old number still stands in another claim.
        old = "The branch in 0x40cf14 may lie in the 113 KB range that was not decoded."
        new = "No listing came back for 0x40cf14, though 96 bytes were returned by the tool."
        kept = "The undecoded range of the image is 113 KB long."
        merge, claims = _merged(_block(old) + _block(kept), _block(new))

        assert claims == [new, kept] and merge.corrected == ()

    def test_a_short_claim_corrected_under_its_number_is_that_claim(self) -> None:
        old, new = "It contacts one.example.net.", "It contacts two.example.net."

        merge, claims = _merged(_block(old, 1), _block(new, 1))

        assert claims == [new]
        assert merge.placed_by == "number"

    def test_a_short_claim_under_its_number_that_says_something_else_replaces_nothing(
        self,
    ) -> None:
        old, new = "It contacts one.example.net.", "It deletes the shadow copies."

        _merge, claims = _merged(_block(old, 1), _block(new, 1))

        assert claims == [old, new]

    def test_a_defanged_host_written_plainly_is_the_same_claim(self) -> None:
        old, new = "It contacts one[.]example[.]net.", "It contacts one.example.net."

        merge, claims = _merged(_block(old), _block(new))

        assert claims == [new] and merge.corrected == ()

    def test_a_corrected_hash_replaces_the_claim(self) -> None:
        old, new = (HASHED.format(pair * 32) for pair in ("a1", "b2"))

        merge, claims = _merged(_block(old), _block(new))

        assert claims == [new]
        assert merge.corrected == ((1, old, 1, ("a1" * 32,), ("b2" * 32,)),)

    def test_a_correction_that_may_mean_two_claims_replaces_neither(self) -> None:
        three = ONE.replace("one.", "three.")

        merge, claims = _merged(_block(ONE) + _block(three), _block(TWO))

        assert sorted(claims) == sorted([ONE, three, TWO])
        assert merge.corrected == () and len(merge.beside) == 2

    def test_a_correction_does_not_bring_back_a_withdrawn_claim(self) -> None:
        answer = _block(TWO) + "WITHDRAW CLAIM 1: the host is a decoy.\n"

        merge, claims = _merged(_block(ONE) + _block(OTHER), answer)

        assert claims == [OTHER, TWO]
        assert [number for number, _s, _r in merge.withdrawn] == [1]

    def test_a_claim_corrected_into_its_withdrawn_twin_stands_once(self) -> None:
        answer = _block(TWO, 1) + "WITHDRAW CLAIM 2: same as claim 1.\n"

        merge, claims = _merged(_block(ONE, 1) + _block(TWO, 2), answer)

        assert claims == [TWO]
        assert [number for number, _s, _r in merge.withdrawn] == [2]

    def test_a_withdrawn_claim_stays_withdrawn_beside_its_sibling(self) -> None:
        answer = _block(TWO, 2) + "WITHDRAW CLAIM 1: the host is a decoy.\n"

        _merge, claims = _merged(_block(ONE, 1) + _block(TWO, 2), answer)

        assert claims == [TWO]


THREE = ONE.replace("one.", "three.")


class TestAQuotedNameIsAWholeWord:
    OLD = "The loader registers a window class named `extra` before it hides the console."
    NEW = "The loader registers a window class named `Qx7Camp` before it hides the console."
    TAIL = (
        "hides the console window, starts a second thread and waits there for commands "
        "from the operator over the encrypted channel."
    )

    def test_a_name_inside_a_longer_word_is_not_stated(self) -> None:
        answer = _block("The archive is extracted to the temporary folder.")
        in_force = _isr(_block(self.OLD))

        (row,) = dropped_values(in_force, _isr(answer), answer)
        assert row.missing == ("extra",)
        ((_claim, missing),) = dropped_claims(in_force, _isr(answer), answer)
        assert missing == ("extra",)

    @pytest.mark.parametrize(
        ("name", "text", "stated"),
        [
            ("extra", "It is extracted.", False),
            ("extra", "An _extra field.", False),
            ("extra", "The extra2 value.", False),
            ("extra", "It is extracted into Extra.", True),
            ("extra", "The class extra-large.", True),
            ("#1", "It is item #12 of the list.", False),
            ("#1", "It is item #1 of the list.", True),
            ("%qx%", "The folder abc%qx%def.", True),
            ("-run", "It starts with -runas.", False),
            ("-run", "It starts with x-run.", True),
        ],
    )
    def test_a_name_is_bounded_at_its_letters(self, name: str, text: str, stated: bool) -> None:
        in_force = _isr(_block(f"The loader reads the setting `{name}` at start."))
        answer = _block(text)

        missing = {v for row in dropped_values(in_force, _isr(answer), answer) for v in row.missing}

        assert (name not in missing) is stated

    def test_a_longer_word_restates_no_claim_about_the_name(self) -> None:
        merge, claims = _merged(
            _block(self.OLD) + _block(OTHER),
            _block("The loader extracted a window class `Qx7Camp` and hides the console.")
            + _block(OTHER),
        )

        assert self.OLD in claims and merge.corrected == ()

    def test_a_name_in_place_of_a_name_is_a_correction(self) -> None:
        merge, claims = _merged(_block(self.OLD) + _block(OTHER), _block(self.NEW))

        assert claims == [self.NEW, OTHER]
        assert [row[3:] for row in merge.corrected] == [(("extra",), ("Qx7Camp",))]

    @pytest.mark.parametrize("place", ["C:\\Users\\Public\\qx7.dat", "qx9.exe"])
    def test_a_name_and_a_path_or_a_file_name_correct_neither_the_other(self, place: str) -> None:
        named = "The loader stores its decrypted settings in `Qx7Camp`, " + self.TAIL
        placed = f"The loader stores its decrypted settings in {place}, {self.TAIL}"
        for old, new in ((named, placed), (placed, named)):
            merge, claims = _merged(_block(old) + _block(OTHER), _block(new))

            assert merge.corrected == () and [row[0] for row in merge.beside] == [1]
            assert old in claims and new in claims

    @pytest.mark.parametrize("numbered", [None, 1])
    def test_a_name_and_a_quoted_file_name_correct_neither_the_other(
        self, numbered: int | None
    ) -> None:
        # The extension is none the platform lists, so only its form says it is a file.
        old = "The loader stores its decrypted settings in `Qx7Camp`, " + self.TAIL
        new = "The loader stores its decrypted settings in `ReadQx7.zzq`, " + self.TAIL
        merge, _claims = _merged(_block(old, numbered) + _block(OTHER), _block(new, numbered))

        assert merge.corrected == ()

    def test_a_name_beside_a_new_path_is_no_single_correction(self) -> None:
        new = self.NEW.replace("before", "from C:\\Users\\Public\\qx7.dat before")
        merge, claims = _merged(_block(self.OLD) + _block(OTHER), _block(new))

        assert merge.corrected == () and self.OLD in claims

    def test_a_file_name_in_place_of_a_path_is_a_correction(self) -> None:
        old = "The loader stores its settings in C:\\Public\\qx7.dat, " + self.TAIL
        new = "The loader stores its settings in qx9.exe, " + self.TAIL
        merge, claims = _merged(_block(old) + _block(OTHER), _block(new))

        assert claims == [new, OTHER] and [row[0] for row in merge.corrected] == [1]

    def test_a_name_is_looked_for_in_linear_time(self) -> None:
        def read(text: str) -> None:
            assert not any(_written_in("aaaa", text, False) for _ in range(20))

        assert_scales(lambda n: "a" * n + " extra" * n, 20_000, read)


class TestAPathWrittenByItsFileName:
    LIKELY = (
        "Once it holds the mutex `Qx7Camp`, the sample starts {} and writes a second program "
        "into it; the write is likely."
    )
    SEEN = LIKELY.replace("is likely", "is confirmed by the trace")

    def _pair(self, was: str, now: str) -> tuple[Any, list[str], str, str]:
        old, new = self.LIKELY.format(was), self.SEEN.format(now)
        return *_merged(_block(old) + _block(OTHER), _block(new)), old, new

    @pytest.mark.parametrize(
        ("path", "name"),
        [
            ("C:\\Tools\\host.exe", "host.exe"),
            ("%TEMP%\\host.exe", "Host.exe"),
            ('"C:\\Program Files\\My Tools\\host.exe"', "host.exe"),
            ("\\\\srv\\share\\host.exe", "host.exe"),
            ('"C:\\\\Program Files (x86)\\\\Vendor\\\\host.dll"', "host.dll"),
            ("/opt/tools/host.sh", "host.sh"),
            ("/usr/bin/crontab", "`crontab`"),
        ],
    )
    def test_the_shorter_wording_replaces_and_the_directory_is_recorded(
        self, path: str, name: str
    ) -> None:
        merge, claims, old, new = self._pair(path, name)

        assert claims == [new, OTHER] and merge.beside == () and merge.corrected == ()
        (row,) = dropped_values(_isr(_block(old)), merge.merged, _block(new))
        assert row.missing == (path.strip('"').casefold(),)

    @pytest.mark.parametrize("name", ["host.exe", "host.sh"])
    def test_the_longer_wording_replaces_too(self, name: str) -> None:
        folder = "/opt/tools/" if name.endswith(".sh") else "C:\\Tools\\"
        merge, claims, _old, new = self._pair(name, folder + name)

        assert claims == [new, OTHER] and merge.beside == ()

    def test_another_path_with_the_name_is_another_value(self) -> None:
        old = f"{self.LIKELY.format('C:\\Tools\\host.exe')} The routine at 0x40cf20 does it."
        new = f"{self.SEEN.format('C:\\Other\\host.exe')} The routine at 0x40cf20 does it."
        for block in (new, new + " It is named host.exe."):
            merge, claims = _merged(_block(old) + _block(OTHER) + _block(ONE), _block(block))
            assert merge.unnamed == ()
            # One path in place of one other is a correction, and is stated as one.
            assert claims[0] == block
            assert [row[3:] for row in merge.corrected] == [
                (("C:\\Tools\\host.exe",), ("C:\\Other\\host.exe",))
            ]

    def test_two_paths_with_one_name_are_not_told_by_it(self) -> None:
        merge, claims, old, new = self._pair(
            "C:\\Tools\\host.exe or C:\\Other\\host.exe", "host.exe"
        )

        assert old in claims and new in claims and len(merge.beside) == 1

    def test_a_name_two_claims_hold_in_two_folders_replaces_neither(self) -> None:
        first, second = (
            self.LIKELY.format(p) for p in ("C:\\Tools\\host.exe", "C:\\Other\\host.exe")
        )
        new = self.SEEN.format("host.exe")
        merge, claims = _merged(_block(first) + _block(second), _block(new))

        assert claims == [first, second, new] and len(merge.beside) == 2

    @pytest.mark.parametrize(
        "command",
        [
            "C:\\Windows\\System32\\rundll32.exe C:\\Tools\\host.dll",
            "%WINDIR%\\rundll32.exe %TEMP%\\host.dll",
            "C:\\Windows\\regsvr32.exe /s \\\\srv\\share\\host.dll",
            "C:\\Tools\\sh.exe /opt/tools/host.dll",
            "C:\\Windows\\regsvr32.exe /i:C:\\Tools\\host.dll",
        ],
    )
    def test_a_command_line_is_not_told_by_its_last_argument(self, command: str) -> None:
        merge, claims, old, new = self._pair(f"`{command}`", "host.dll")

        assert old in claims and new in claims
        assert [left for *_claim, left in merge.beside] == [(command,)]

    def test_a_registry_key_is_not_told_by_its_last_component(self) -> None:
        for key in ("HKCU\\Software\\Run\\host.exe", "HKEY_USERS\\Run\\host.exe"):
            merge, claims, old, new = self._pair(key, "host.exe")

            assert old in claims and new in claims and merge.beside


class TestATechniqueIdIdentifiesNoClaim:
    DELETES = "The sample deletes its own file after launch."
    CLEARS = "The operator clears every event log on shutdown."

    def test_a_block_with_the_id_alone_replaces_no_claim(self) -> None:
        merge, claims = _merged(
            _block(self.DELETES, technique="T1070"), _block(self.CLEARS, technique="T1070")
        )

        assert claims == [self.DELETES, self.CLEARS]
        assert merge.replaced == () and [n for n, _s in merge.carried] == [1]

    def test_nor_does_one_with_another_host(self) -> None:
        other = "Its installer is fetched from two.example.net at start."
        merge, claims = _merged(_block(ONE, technique="T1071"), _block(other, technique="T1071"))

        assert claims == [ONE, other] and merge.corrected == ()

    def test_the_same_words_or_the_same_host_beside_it_do(self) -> None:
        worded = self.DELETES.replace("after launch", "after the launch succeeds")
        hosted = "Requests go out to one.example.net for as long as it runs."
        for old, new in ((self.DELETES, worded), (ONE, hosted)):
            _merge, claims = _merged(_block(old, technique="T1070"), _block(new, technique="T1070"))

            assert claims == [new]

    def test_under_the_claim_s_number_half_the_words_do(self) -> None:
        reworded = "The sample removes its own file once launch is over."
        for new, claims_now in ((reworded, [reworded]), (self.CLEARS, [self.DELETES, self.CLEARS])):
            _merge, claims = _merged(
                _block(self.DELETES, 1, "T1070"), _block(new, 1, technique="T1070")
            )

            assert claims == claims_now

    def test_without_the_number_half_the_words_leave_it_beside_marked(self) -> None:
        reworded = "The sample removes its own file once launch is over."
        merge, claims = _merged(
            _block(self.DELETES, technique="T1070"), _block(reworded, technique="T1070")
        )
        note = (
            "claim 2 of the answer the round-{} revision left in force; this earlier one was "
            "not withdrawn"
        )

        assert claims == [self.DELETES, reworded]
        assert merge.beside == ((1, self.DELETES, 2, ()),)
        assert merge.merged.claims[0].carried_beside == note.format(1)
        # The note stays for as long as the two stand.
        later = merge_revision(merge.merged, _isr(_block(OTHER)), _block(OTHER), 2).merged
        assert later.claims[0].carried_beside == note.format(2)

    def test_a_retry_that_writes_another_claim_with_the_id_writes_it_not_again(self) -> None:
        claim = _isr(_block(self.DELETES, technique="T1070")).claims[0]

        assert rewritten_in(claim, _isr(_block(self.CLEARS, technique="T1070"))) is None
        assert rewritten_in(claim, _isr(_block(self.DELETES, technique="T1070"))) == 1


class TestAValueTheClaimNoLongerNames:
    LISTENS = "The sample listens on port 8080 for operator commands."
    OPENS = "The dropper opens port 8080 on the router through a mapping request."
    ANEW = (
        "The sample actually listens on port 9090 for incoming operator commands, not the "
        "earlier one."
    )

    def test_a_number_that_stands_elsewhere_is_stated_as_no_longer_named(self) -> None:
        merge, claims = _merged(
            _block(self.LISTENS) + _block(self.OPENS), _block(self.ANEW) + _block(self.OPENS)
        )

        assert claims == [self.ANEW, self.OPENS] and merge.corrected == ()
        assert merge.unnamed == ((1, ("8080",)),)
        (said,) = [s for s in merge.sentences("static", 1) if "no longer name" in s]
        assert said.startswith("Claims of the static analyst's answer in force")
        assert said.endswith("no longer name: claim 1 (8080).")

    def test_one_row_states_every_claim_of_the_revision_without_its_sentence(self) -> None:
        waits = "The updater waits 7300 seconds between two requests for its settings."
        waits_anew = (
            "The updater actually waits some seconds between two requests for its settings."
        )
        both = self.OPENS + " It retries after 7300 seconds."
        merge, claims = _merged(
            _block(self.LISTENS) + _block(waits) + _block(both),
            _block(self.ANEW) + _block(waits_anew) + _block(both),
        )

        assert claims == [self.ANEW, waits_anew, both]
        (said,) = [s for s in merge.sentences("static", 1) if "no longer name" in s]
        assert said.endswith("no longer name: claim 1 (8080), claim 2 (7300).")
        assert self.LISTENS not in said and waits not in said

    GROUPED = "The sample listens on port 8080 and reads 731,440 bytes of operator commands."

    @pytest.mark.parametrize(
        "elsewhere", ["It stops after 440 tries.", "It stops after 731 tries."]
    )
    def test_a_part_of_a_number_with_separators_is_no_value_it_named(self, elsewhere: str) -> None:
        anew = "The sample listens on port 8080 and reads all bytes of operator commands."
        merge, claims = _merged(
            _block(self.GROUPED) + _block(elsewhere), _block(anew) + _block(elsewhere)
        )

        assert claims == [anew, elsewhere]
        assert merge.unnamed == () and merge.corrected == ()

    def test_nor_is_it_the_old_or_the_new_value_of_a_correction(self) -> None:
        elsewhere = "It stops after 440 tries, 300 seconds apart."
        for old, new, corrected in (
            (self.GROUPED, self.GROUPED.replace("731,440", "731,552"), []),
            (
                self.GROUPED.replace("731,440", "300").replace("8080", "731"),
                self.GROUPED.replace("8080", "731"),
                [(("300",), ("731,440",))],
            ),
        ):
            merge, claims = _merged(
                _block(old) + _block(elsewhere), _block(new) + _block(elsewhere)
            )

            assert claims == [new, elsewhere]
            assert [row[3:] for row in merge.corrected] == corrected

    @pytest.mark.parametrize(
        ("held", "states"),
        [
            ("reads 2,504 bytes of configuration data", "reads 2504 bytes of configuration data"),
            ("opens ports 443,445 for settings", "opens ports 443,3389 for settings"),
        ],
    )
    def test_a_number_beside_a_separated_one_that_changed_corrects_none(
        self, held: str, states: str
    ) -> None:
        waits = "then waits 30 seconds between two requests to its operator server."
        old = f"The loader {held}, {waits}"
        new = old.replace(held, states).replace("30 seconds", "some seconds")
        elsewhere = "It stops after 30 tries."
        merge, claims = _merged(_block(old) + _block(elsewhere), _block(new) + _block(elsewhere))

        assert claims == [new, elsewhere] and merge.corrected == ()
        assert merge.unnamed == ((1, ("30",)),)

    def test_a_number_with_separators_is_left_out_as_one_value(self) -> None:
        anew = "The sample listens on port 8080 and reads all bytes of operator commands."
        elsewhere = "It stops after 731,440 tries."
        merge, _claims = _merged(
            _block(self.GROUPED) + _block(elsewhere), _block(anew) + _block(elsewhere)
        )

        assert merge.unnamed == ((1, ("731,440",)),)

    def test_a_number_with_separators_is_corrected_as_one_value(self) -> None:
        elsewhere = "It stops after 731440 tries."
        anew = self.GROUPED.replace("731,440", "731,552")
        merge, _claims = _merged(
            _block(self.GROUPED) + _block(elsewhere), _block(anew) + _block(elsewhere)
        )

        assert [row[3:] for row in merge.corrected] == [(("731,440",), ("731,552",))]

    def test_a_number_joined_to_its_unit_is_corrected_by_no_part_of_it(self) -> None:
        old = self.GROUPED.replace("731,440 bytes", "1,234KB")
        merge, claims = _merged(_block(old), _block(old.replace("1,234KB", "5,234KB")))

        assert claims == [old.replace("1,234KB", "5,234KB")]
        assert merge.corrected == () and merge.unnamed == ()

    def test_a_number_that_also_stands_by_itself_is_one(self) -> None:
        old = self.GROUPED.replace("8080", "440")
        anew = "The sample listens on a port and reads 731,552 bytes of operator commands."
        elsewhere = "It stops after 440 tries."
        merge, _claims = _merged(_block(old) + _block(elsewhere), _block(anew) + _block(elsewhere))

        assert merge.unnamed == ((1, ("440",)),)

    @pytest.mark.parametrize(
        ("held", "other"),
        [
            (
                "The program is written in Go, and no version stands in its 14,384 strings.",
                "API names in the 14,384 strings are leads on what the code calls, no call read.",
            ),
            (
                "No packing is shown: the data section holds 457,728 bytes on disk and 757,440 "
                "in memory, with the cipher tables at 0x259300.",
                "The file holds published cipher constants, among them the tables at 0x259300.",
            ),
            (
                "The process list is walked with a name stored at offset 1271751.",
                "A shell command that sets protection off is stored at 1,271,751 in a script.",
            ),
        ],
    )
    def test_a_shared_size_or_count_makes_no_claim_another(self, held: str, other: str) -> None:
        merge, claims = _merged(_block(held), _block(other))

        assert claims == [held, other] and merge.replaced == ()

    def test_separated_numbers_are_read_in_linear_time(self) -> None:
        for shape in ("111,222,", "1,234 ", "1,", ",111", "1,234.5 ", "1,234k", "1 000 "):
            assert_scales(lambda n, shape=shape: shape * n + "4444", 100_000, _stated_decimals)

    def test_a_correction_and_a_value_left_out_of_the_answer_are_no_such_row(self) -> None:
        corrected = self.LISTENS.replace("8080", "9090")
        merge, _claims = _merged(
            _block(self.LISTENS) + _block(self.OPENS), _block(corrected) + _block(self.OPENS)
        )
        assert merge.unnamed == () and [row[3:] for row in merge.corrected] == [
            (("8080",), ("9090",))
        ]
        # Stated nowhere any more, it is among the values the answer dropped.
        merge, _claims = _merged(_block(self.LISTENS) + _block(OTHER), _block(self.ANEW))
        assert merge.unnamed == ()

    def test_a_value_in_another_spelling_is_still_named(self) -> None:
        old = "The routine at 0x40cf14 waits 15 seconds for one.example.net to answer."
        new = "The routine FUN_0040cf14 waits 0xf seconds for one[.]example[.]net to answer it."
        merge, claims = _merged(_block(old) + _block(ONE), _block(new) + _block(ONE))

        assert claims == [new, ONE] and merge.unnamed == ()


class TestABlockThatMayCorrectAWithdrawnClaim:
    def test_the_withdrawn_claim_s_own_wording_corrects_no_other(self) -> None:
        answer = _block(TWO).replace("ev_0001", "ev_0002")
        answer += "WITHDRAW CLAIM 2: replaced by the claim above.\n"

        merge, claims = _merged(_block(ONE, 1) + _block(TWO, 2) + _block(OTHER, 3), answer)

        assert claims == [ONE, TWO, OTHER]
        assert merge.corrected == () and merge.withdrawn == ()
        assert [n for n, _s, _now, _left in merge.beside] == [1]
        # The withdrawal that did not stand is on the record.
        assert merge.set_aside == ((2, TWO, "replaced by the claim above."),)
        (said,) = [s for s in merge.sentences("static", 1) if "set aside" in s]
        assert "withdrew claim 2" in said and "(replaced by the claim above)" in said

    def test_a_block_that_may_correct_either_of_two_corrects_neither(self) -> None:
        answer = _block(THREE) + "WITHDRAW CLAIM 2: wrong host.\n"

        merge, claims = _merged(_block(ONE, 1) + _block(TWO, 2), answer)

        assert claims == [ONE, THREE]
        assert merge.corrected == () and merge.set_aside == ()
        assert [(n, reason) for n, _s, reason in merge.withdrawn] == [(2, "wrong host.")]


class TestABlockNumberedPastTheLastClaim:
    def test_it_adds_a_claim_and_corrects_none(self) -> None:
        merge, claims = _merged(_block(ONE, 1) + _block(OTHER, 2), _block(TWO, 3) + _block(OTHER))

        assert claims == [ONE, OTHER, TWO]
        assert merge.corrected == () and merge.added == 1

    def test_a_block_without_a_number_beside_it_still_corrects(self) -> None:
        added = "The installer deletes the shadow copies of the disk."

        merge, claims = _merged(_block(ONE, 1) + _block(OTHER, 2), _block(TWO) + _block(added, 3))

        assert claims == [TWO, OTHER, added]
        assert [row[0] for row in merge.corrected] == [1]


class TestAnswersOfManyClaims:
    HIDES = "The loader hides its {} window from the users of the desktop."
    CONCEALS = "The loader conceals its {} window from the users of the desktop."

    @staticmethod
    def _name(n: int) -> str:
        return "".join("abcdefghij"[int(digit)] * 2 for digit in str(n))

    def _plain(self, shape: str, n: int) -> str:
        return "".join(_block(shape.format(self._name(i))) for i in range(n))

    def test_a_claim_without_values_is_found_in_other_words(self) -> None:
        first = _isr(self._plain(self.HIDES, 30))
        rewritings = Rewritings(_isr(self._plain(self.CONCEALS, 30)))

        assert [rewritings.of(claim) for claim in first.claims] == list(range(1, 31))

    def test_a_block_that_holds_another_claim_by_a_name_is_that_claim_s(self) -> None:
        claim = _isr(_block("The loader hides its main window from the users.")).claims[0]
        held = _isr(_block("A window class named `Qxwindowed` is registered.")).claims
        retry = _isr(_block("The loader hides its main qxwindowed window from the users."))

        assert rewritten_in(claim, retry) == 1
        assert rewritten_in(claim, retry, held) is None

    def test_claims_without_values_are_matched_in_linear_time(self) -> None:
        def _answers(n: int) -> tuple[AgentISR, AgentISR]:
            return _isr(self._plain(self.HIDES, n)), _isr(self._plain(self.CONCEALS, n))

        def _match(answers: tuple[AgentISR, AgentISR]) -> None:
            first, retry = answers
            rewritings = Rewritings(retry, first.claims[::2])
            for claim in first.claims:
                rewritings.of(claim)

        small, large = _answers(100), _answers(400)
        # Each sentence's words are kept, and read before the count.
        _match(small)
        _match(large)

        assert calls(lambda: _match(large)) < 6 * calls(lambda: _match(small))


class TestARevisionByNumber:
    def test_a_number_over_another_claim_s_sentence_replaces_neither(self) -> None:
        _merge, claims = _merged(_block(ONE, 1) + _block(TWO, 2), _block(TWO, 1))

        assert ONE in claims and TWO in claims

    LOCKS = (
        "The sample carries ransomware impact capability and no encryption routine was run "
        "or emulated."
    )
    LOCKS_ANEW = (
        "File encryption is supported by the renamed files, although no row shows one file changed."
    )
    HOSTS = (
        "The sample contacts one.example.net and two.example.net on port 8080 for operator "
        "commands."
    )
    HOSTS_NOW = HOSTS.replace("one.", "seven.").replace("two.", "nine.")

    def _pair(self, third: str = "", named: Any = None) -> tuple[Any, list[Any]]:
        in_force = _block(self.LOCKS, 1, "T1486") + _block(self.HOSTS, 2, "T1071")
        answer = _block(self.LOCKS_ANEW, 1, "T1486") + _block(self.HOSTS_NOW, 2, "T1071") + third
        merge = merge_revision(_isr(in_force), _isr(answer), answer, 1, named)
        return merge, merge.merged.claims

    def test_a_reworded_technique_claim_leaves_the_other_numbers_read(self) -> None:
        merge, claims = self._pair()

        assert [c.claim for c in claims] == [self.LOCKS, self.HOSTS_NOW, self.LOCKS_ANEW]
        assert merge.placed_by == "number" and merge.replaced == (2,)
        assert merge.beside == ((1, self.LOCKS, 3, ()),)
        assert claims[0].carried_beside.startswith("claim 3 of the answer")
        # The text's own claim 1 is the block, not the claim it stands beside.
        assert dict(merge.numbering) == {1: 3, 2: 2}

    def test_a_blocking_line_on_it_withdraws_nothing_by_rule(self) -> None:
        merge, claims = self._pair(named={1: [(1, True)]})

        assert merge.withdrawn_by_rule == () and merge.replaced == (2,)
        assert claims[0].claim == self.LOCKS and claims[0].carried_beside
        assert claims[0].carried_contested_by == ["L1 (round 1)"]

    def test_a_block_without_a_number_beside_them_changes_nothing_of_it(self) -> None:
        merge, claims = self._pair(_block(OTHER))

        assert [c.claim for c in claims] == [self.LOCKS, self.HOSTS_NOW, self.LOCKS_ANEW, OTHER]
        assert merge.placed_by == "statement" and merge.replaced == (2,)
        assert merge.beside == ((1, self.LOCKS, 3, ()),)

    def test_no_other_confirmed_number_leaves_the_revision_placed_by_statement(self) -> None:
        for second in ("", _block(OTHER, 3), "CLAIM 2: Withdrawn, wrong host.\n"):
            answer = _block(self.LOCKS_ANEW, 1, "T1486") + second
            merge, claims = _merged(
                _block(self.LOCKS, 1, "T1486") + _block(self.HOSTS, 2, "T1071"), answer
            )

            assert merge.placed_by == "statement" and merge.beside == ()
            assert self.LOCKS in claims and self.LOCKS_ANEW in claims

    RUNS = "The sample writes the Run key value `Qx7Camp`."
    CARRIES = "Web protocols carry the command traffic of this family."
    ASKS = "The updater requests its settings from upd.example.org on port 9443 every ten minutes."
    ASKS_NOW = ASKS.replace("minutes.", "minutes after a check of the locale.")

    def _renumbered(
        self, second: str, before: str = "", after: str = "", named: Any = None
    ) -> tuple[Any, list[Any]]:
        in_force = (
            _block(self.RUNS, 1) + _block(self.CARRIES, 2, "T1071") + _block(self.ASKS, 3, "T1071")
        )
        answer = before + _block(self.RUNS, 1) + _block(second, 2, "T1071") + after
        merge = merge_revision(_isr(in_force), _isr(answer), answer, 1, named)
        stands = merge.merged if merge.merged is not None else _isr(answer)
        return merge, stands.claims

    def test_a_block_that_writes_another_claim_is_no_new_wording_of_its_number_s(self) -> None:
        merge, claims = self._renumbered(self.ASKS_NOW, named={3: [(1, True)]})

        assert [c.claim for c in claims] == [self.RUNS, self.CARRIES, self.ASKS_NOW]
        assert merge.placed_by == "statement" and merge.replaced == (1, 3)
        assert merge.withdrawn_by_rule == () and merge.beside == ()
        assert not claims[1].carried_beside

    def test_nor_where_the_claim_of_its_number_is_withdrawn(self) -> None:
        withdraws = "WITHDRAW CLAIM 2: not supported.\n\n"
        moved = self.ASKS_NOW.replace("upd.", "cfg.")
        for second, corrected in (
            (self.ASKS_NOW, []),
            (moved, [(("upd.example.org",), ("cfg.example.org",))]),
        ):
            merge, claims = self._renumbered(second, before=withdraws)

            assert [c.claim for c in claims] == [self.RUNS, second]
            assert [n for n, *_row in merge.withdrawn] == [2]
            assert [row[3:] for row in merge.corrected] == corrected

    def test_nor_where_a_block_beside_it_wrote_no_number(self) -> None:
        merge, claims = self._renumbered(self.ASKS_NOW, after=_block(OTHER))

        assert [c.claim for c in claims] == [self.RUNS, self.CARRIES, self.ASKS_NOW, OTHER]
        assert merge.beside == () and not claims[1].carried_beside

    def test_the_numbers_hold_where_the_other_claim_has_its_own_block(self) -> None:
        merge, claims = self._renumbered(self.ASKS_NOW, after=_block(self.ASKS, 3, "T1071"))

        assert merge.placed_by == "number" and merge.replaced == (1, 3)
        assert merge.beside == ((2, self.CARRIES, 4, ()),)
        assert [c.claim for c in claims] == [self.RUNS, self.CARRIES, self.ASKS, self.ASKS_NOW]


class TestARetryByNumber:
    def test_a_retry_that_writes_claim_two_as_claim_one_is_not_merged(self) -> None:
        first = _isr(_block(ONE, 1) + _block(TWO, 2))
        answer = _block(TWO.replace("ten", "twenty"), 1)

        merge = merge_retry(first, _isr(answer), answer, asked=[0])

        assert merge.merged is None
        assert "claim 2 states as claim 1" in merge.why

    def test_a_retry_that_corrects_the_host_of_the_claim_asked_about_is_merged(self) -> None:
        first = _isr(_block(ONE, 1) + _block(OTHER, 2))
        answer = _block(TWO, 1)

        merge = merge_retry(first, _isr(answer), answer, asked=[0])

        assert merge.merged is not None
        assert [c.claim for c in merge.merged.claims] == [TWO, OTHER]
