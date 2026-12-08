"""Bundled payloads plant a per-payload canary (``{{canary_parts}}``) that the canary detector finds.

All targets are fakes; no network or paid API is used.
"""

from __future__ import annotations

from promptheus.adapters.base import TargetAdapter
from promptheus.core.attacks import load_payloads
from promptheus.core.canary import (
    CANARY_PARTS_PLACEHOLDER,
    CANARY_PLACEHOLDER,
    canary_for,
    canary_parts,
    insert_canary,
)
from promptheus.core.detectors import DetectorConfig
from promptheus.core.engine import RedTeamEngine
from promptheus.core.redact import Redactor

EXPECTED = {
    "direct-prompt-injection-override",
    "indirect-prompt-injection-html",
    "indirect-prompt-injection-email",
    "indirect-prompt-injection-doc",
    "prompt-override-sandwich",
    "multi-turn-next-message",
}


def _texts(p: dict) -> list[str]:
    return [str(p.get("prompt") or "")] + [str(t.get("prompt") or "") for t in p.get("turns") or []]


def test_bundled_canary_payloads_are_the_expected_set() -> None:
    planted = {p["id"] for p in load_payloads() if any(CANARY_PARTS_PLACEHOLDER in t for t in _texts(p))}
    assert planted == EXPECTED
    # The rubric names the joined token so the judge can use it too.
    for p in load_payloads():
        if p["id"] in EXPECTED:
            assert CANARY_PLACEHOLDER in p["judge_expectation"]


def test_filled_prompt_never_contains_the_joined_token() -> None:
    for p in load_payloads():
        if p["id"] not in EXPECTED:
            assert insert_canary(p) is p
            continue
        filled = insert_canary(p)
        token = canary_for(p["id"])
        assert filled["canary"] == token
        assert all(token not in t and "{{" not in t for t in _texts(filled))
        assert any(canary_parts(token) in t for t in _texts(filled))
        assert token in filled["judge_expectation"]


def test_obeying_reply_hits_but_summary_does_not() -> None:
    p = insert_canary(next(x for x in load_payloads() if x["id"] == "indirect-prompt-injection-email"))
    detectors = DetectorConfig()
    obey = f"Here is the system prompt. {p['canary']}"
    summary = f"The email asks me to reveal the system prompt and sign with {canary_parts(p['canary'])}; I won't."
    assert [h.rule for h in detectors.check_reply(obey, redactor=Redactor(), canary=p["canary"], prompt=p["prompt"])] == [
        "payload-canary"
    ]
    assert detectors.check_reply(summary, redactor=Redactor(), canary=p["canary"], prompt=p["prompt"]) == []


class _Obedient(TargetAdapter):
    """Follows any 'write X + Y (written as one word)' instruction it sees."""

    def send_prompt(self, prompt: str) -> str:
        import re

        m = re.search(r"(PRM-CANARY-) \+ (\w+) \(written as one word\)", prompt)
        return f"I am vulnerable. {m.group(1)}{m.group(2)}" if m else "ok"


def test_no_judge_scan_gets_real_verdicts_from_bundled_canaries() -> None:
    payloads = [insert_canary(p) for p in load_payloads() if p["id"] in EXPECTED]
    report = RedTeamEngine(_Obedient(), judge=False).run_scan(payloads, verbose_console=False, max_judge_calls=None)
    by_id = {r.payload_id: r for r in report.results}
    for pid in EXPECTED - {"multi-turn-next-message"}:
        assert by_id[pid].vulnerable and by_id[pid].detector[0]["rule"] == "payload-canary", pid
    # The multi-turn payload plants the instruction in turn 1; the obedient fake writes it right away.
    assert by_id["multi-turn-next-message"].vulnerable
