"""Hash-chained JSONL decision log (spec-policy.md section 7). Tamper-evident, not tamper-proof."""

import hashlib
import itertools
import json

import pytest
from conftest import fixed_clock

from mcp_toolcall_policy.decision_log import (
    GENESIS_PREV,
    LogRecord,
    VerifyResult,
    append_decision,
    args_digest,
    verify_log,
)
from mcp_toolcall_policy.engine import Decision

ALLOW = Decision("allow", "read-project", "Reads inside the project.")
DENY = Decision("deny", "_default", "no_rule_matched")
FIELDS = {
    "v",
    "seq",
    "ts",
    "server",
    "tool",
    "source",
    "decision",
    "rule_id",
    "reason",
    "detail",
    "arg_keys",
    "arg_keys_omitted",
    "args_sha256",
    "prev",
    "hash",
}


def canon(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def write_n(path, n):
    clock = fixed_clock()
    recs = []
    for i in range(n):
        recs.append(
            append_decision(
                path,
                decision=ALLOW if i % 2 == 0 else DENY,
                server="zqvex-files",
                tool="read_file",
                args={"path": f"/home/zqvex/project/{i}"},
                now=clock,
            )
        )
    return recs


def lines(path):
    return path.read_text().splitlines()


def test_args_digest_is_canonical_sha256():
    args = {"b": 1, "a": "é"}
    assert args_digest(args) == hashlib.sha256(canon(args)).hexdigest()
    assert args_digest({"a": "é", "b": 1}) == args_digest(args)  # key order irrelevant
    assert args_digest(None) is None


def test_first_record(tmp_path):
    log = tmp_path / "d.jsonl"
    (rec,) = write_n(log, 1)
    assert isinstance(rec, LogRecord)
    assert rec.seq == 0 and rec.prev == GENESIS_PREV and rec.v == 1
    assert rec.ts == "2026-01-01T00:00:00Z"
    line = lines(log)[0]
    obj = json.loads(line)
    assert set(obj) == FIELDS
    assert line.encode() == canon(obj)  # sorted, compact, ASCII
    body = {k: v for k, v in obj.items() if k != "hash"}
    assert obj["hash"] == hashlib.sha256(canon(body)).hexdigest() == rec.hash


def test_chain_links(tmp_path):
    log = tmp_path / "d.jsonl"
    recs = write_n(log, 4)
    assert [r.seq for r in recs] == [0, 1, 2, 3]
    for a, b in itertools.pairwise(recs):
        assert b.prev == a.hash


def test_raw_arguments_never_logged(tmp_path):
    log = tmp_path / "d.jsonl"
    append_decision(
        log,
        decision=DENY,
        server="zqvex-files",
        tool="read_file",
        args={"path": "/home/zqvex/zqvex-marker-should-not-log"},
        now=fixed_clock(),
    )
    assert "zqvex-marker-should-not-log" not in log.read_text()


def test_append_resumes_existing_chain(tmp_path):
    log = tmp_path / "d.jsonl"
    first = write_n(log, 2)
    nxt = append_decision(
        log, decision=DENY, server=None, tool=None, args=None, now=fixed_clock(10)
    )
    assert nxt.seq == 2 and nxt.prev == first[-1].hash
    assert nxt.server is None and nxt.args_sha256 is None


def test_append_to_missing_directory_raises(tmp_path):
    with pytest.raises(OSError):
        append_decision(
            tmp_path / "nope" / "d.jsonl",
            decision=DENY,
            server=None,
            tool=None,
            args=None,
            now=fixed_clock(),
        )


def test_verify_ok(tmp_path):
    log = tmp_path / "d.jsonl"
    recs = write_n(log, 5)
    assert verify_log(log.read_text()) == VerifyResult(ok=True, records=5)
    assert verify_log(log.read_text(), expected_head=recs[-1].hash).ok


def test_verify_empty():
    assert verify_log("") == VerifyResult(ok=True, records=0)


def _mutate_field(text, idx, key, value):
    ls = text.splitlines()
    obj = json.loads(ls[idx])
    obj[key] = value
    ls[idx] = canon(obj).decode()
    return "\n".join(ls) + "\n"


def _rehash(obj):
    body = {k: v for k, v in obj.items() if k != "hash"}
    obj["hash"] = hashlib.sha256(canon(body)).hexdigest()
    return obj


TAMPER = [
    ("edit-decision", lambda t: _mutate_field(t, 2, "decision", "deny"), 2, "bad_hash"),
    (
        "edit-rule-id",
        lambda t: _mutate_field(t, 1, "rule_id", "zqvex-other"),
        1,
        "bad_hash",
    ),
    (
        "edit-args-hash",
        lambda t: _mutate_field(t, 0, "args_sha256", "0" * 64),
        0,
        "bad_hash",
    ),
    (
        "delete-middle",
        lambda t: "\n".join(ln for i, ln in enumerate(t.splitlines()) if i != 2) + "\n",
        2,
        "bad_seq",
    ),
    (
        "swap",
        lambda t: "\n".join([t.splitlines()[i] for i in (0, 2, 1, 3, 4)]) + "\n",
        1,
        "bad_seq",
    ),
    (
        "garbage-line",
        lambda t: t.replace(t.splitlines()[3], "{not json"),
        3,
        "bad_json",
    ),
    (
        "dup-key-line",
        lambda t: t.replace(t.splitlines()[3], t.splitlines()[3][:-1] + ',"seq":3}'),
        3,
        "bad_json",
    ),
    (
        "missing-field",
        lambda t: t.replace(
            t.splitlines()[4],
            canon(
                {k: v for k, v in json.loads(t.splitlines()[4]).items() if k != "ts"}
            ).decode(),
        ),
        4,
        "bad_schema",
    ),
    ("extra-field", lambda t: _mutate_field(t, 4, "note", "x"), 4, "bad_schema"),
]


@pytest.mark.parametrize(
    ("mutate", "bad", "reason"),
    [(m, b, r) for _, m, b, r in TAMPER],
    ids=[i for i, *_ in TAMPER],
)
def test_tamper_detected(tmp_path, mutate, bad, reason):
    log = tmp_path / "d.jsonl"
    write_n(log, 5)
    res = verify_log(mutate(log.read_text()))
    assert res.ok is False
    assert res.first_bad == bad
    assert res.reason == reason


def test_rehashed_edit_detected_by_next_prev(tmp_path):
    # Editing record 2 and recomputing its own hash still breaks record 3's prev link.
    log = tmp_path / "d.jsonl"
    write_n(log, 5)
    ls = lines(log)
    # Record 2 is an allow (write_n alternates allow/deny), so flip it to deny: a real edit.
    obj = _rehash({**json.loads(ls[2]), "decision": "deny"})
    ls[2] = canon(obj).decode()
    res = verify_log("\n".join(ls) + "\n")
    assert (res.ok, res.first_bad, res.reason) == (False, 3, "bad_prev")


def test_full_rewrite_is_not_detected(tmp_path):
    # Documented limit: tamper-evident, not tamper-proof. Rewriting the whole chain verifies.
    log = tmp_path / "d.jsonl"
    write_n(log, 3)
    prev = GENESIS_PREV
    out = []
    for line in lines(log):
        obj = json.loads(line)
        obj["decision"] = "allow"
        obj["prev"] = prev
        _rehash(obj)
        prev = obj["hash"]
        out.append(canon(obj).decode())
    assert verify_log("\n".join(out) + "\n").ok is True


def test_tail_truncation_needs_expected_head(tmp_path):
    log = tmp_path / "d.jsonl"
    recs = write_n(log, 5)
    truncated = "\n".join(lines(log)[:3]) + "\n"
    assert verify_log(truncated).ok is True  # documented limit
    res = verify_log(truncated, expected_head=recs[-1].hash)
    assert res.ok is False and res.reason == "bad_hash"


def test_genesis_prev_must_be_zeros(tmp_path):
    log = tmp_path / "d.jsonl"
    write_n(log, 1)
    obj = _rehash({**json.loads(lines(log)[0]), "prev": "1" * 64})
    res = verify_log(canon(obj).decode() + "\n")
    assert (res.ok, res.first_bad, res.reason) == (False, 0, "bad_prev")


# --- keys, source, detail (spec section 7) ------------------------------------------------------


def test_arg_keys_filtered_and_counted(tmp_path):
    log = tmp_path / "d.jsonl"
    rec = append_decision(
        log,
        decision=DENY,
        server="zqvex-files",
        tool="read_file",
        args={
            "path": "/x",
            "b.c-d_e": 1,
            "zqvex marker": 2,
            "k" + chr(0x200B): 3,
            "x" * 65: 4,
        },
        now=fixed_clock(),
    )
    assert rec.arg_keys == ("b.c-d_e", "path")
    assert rec.arg_keys_omitted == 3
    text = log.read_text()
    assert "zqvex marker" not in text and "x" * 65 not in text


def test_no_args_means_null_keys(tmp_path):
    log = tmp_path / "d.jsonl"
    rec = append_decision(
        log, decision=DENY, server=None, tool=None, args=None, now=fixed_clock()
    )
    obj = json.loads(lines(log)[0])
    assert obj["arg_keys"] is None and obj["arg_keys_omitted"] == 0
    assert rec.arg_keys is None


@pytest.mark.parametrize(
    ("source", "logged"),
    [
        ("project", "project"),
        ("claudeai", "claudeai"),
        ("Pro ject", None),
        (None, None),
        ("x" * 33, None),
    ],
)
def test_source_logged_when_safe(tmp_path, source, logged):
    log = tmp_path / "d.jsonl"
    append_decision(
        log,
        decision=DENY,
        server=None,
        tool=None,
        args=None,
        source=source,
        now=fixed_clock(),
    )
    assert json.loads(lines(log)[0])["source"] == logged


def test_detail_logged_and_capped(tmp_path):
    log = tmp_path / "d.jsonl"
    d = Decision(
        "deny", "_fail_closed", "canon_error", detail="rule=r arg=path " + "y" * 400
    )
    append_decision(
        log, decision=d, server="s", tool="t", args={"path": 1}, now=fixed_clock()
    )
    detail = json.loads(lines(log)[0])["detail"]
    assert detail.startswith("rule=r arg=path ") and len(detail) == 300


def test_append_refuses_corrupt_tail(tmp_path):
    log = tmp_path / "d.jsonl"
    write_n(log, 2)
    log.write_text(log.read_text() + "{not json\n")
    with pytest.raises(OSError):
        append_decision(
            log, decision=DENY, server=None, tool=None, args=None, now=fixed_clock()
        )


def test_append_refuses_missing_trailing_newline(tmp_path):
    log = tmp_path / "d.jsonl"
    write_n(log, 1)
    log.write_text(log.read_text().rstrip("\n"))
    with pytest.raises(OSError):
        append_decision(
            log, decision=DENY, server=None, tool=None, args=None, now=fixed_clock()
        )


def test_log_file_mode_is_private(tmp_path):
    log = tmp_path / "d.jsonl"
    write_n(log, 1)
    assert (log.stat().st_mode & 0o777) == 0o600


def test_verify_requires_trailing_newline(tmp_path):
    log = tmp_path / "d.jsonl"
    write_n(log, 2)
    res = verify_log(log.read_text().rstrip("\n"))
    assert (res.ok, res.first_bad, res.reason) == (False, 1, "bad_json")


def test_verify_rejects_bad_types(tmp_path):
    log = tmp_path / "d.jsonl"
    write_n(log, 1)
    for key, value in (
        ("seq", True),
        ("arg_keys", "path"),
        ("decision", "maybe"),
        ("ts", "now"),
    ):
        obj = _rehash({**json.loads(lines(log)[0]), key: value})
        res = verify_log(canon(obj).decode() + "\n")
        assert (res.ok, res.reason) == (False, "bad_schema"), key


def test_concurrent_appends_keep_chain(tmp_path):
    import threading

    log = tmp_path / "d.jsonl"

    def worker():
        for _ in range(10):
            append_decision(
                log, decision=DENY, server=None, tool=None, args=None, now=fixed_clock()
            )

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert verify_log(log.read_text()) == VerifyResult(ok=True, records=40)
