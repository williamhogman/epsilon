"""Proposed EXP-3b preflight on fixed, synthetic Board messages."""

import json
import sys
from dataclasses import dataclass
from typing import Optional


def line(record: dict) -> bytes:
    text = json.dumps(
        record, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )
    return text.encode("utf-8") + b"\n"


def valid_seq(value) -> bool:
    return type(value) is int and 0 < value < 2**64


@dataclass(frozen=True)
class Message:
    seq: int
    sender: str
    op_id: Optional[str]
    body: str
    reply_to: Optional[str] = None
    swarm_id: str = "csv"

    def __post_init__(self):
        if self.swarm_id != "csv" or not valid_seq(self.seq):
            raise ValueError("invalid fixture Swarm or sequence")
        if type(self.body) is not str or not self.body.strip():
            raise ValueError("expected a message body")
        if self.sender not in ("coordinator", "writer", "reader"):
            raise ValueError("unknown fixture sender")
        for value in (self.op_id, self.reply_to):
            if value is not None and (
                type(value) is not str or not value
                or value.strip() != value or not value.isprintable()
            ):
                raise ValueError("invalid fixture operation")

    def entry(self) -> dict:
        # ResolvedBoardEntry omits the default Message kind and absent links.
        row = {
            "seq": self.seq, "from": self.sender, "swarm_id": self.swarm_id,
            "mentions": [], "body": self.body, "ts_ms": 0,
            "thread_id": "export", "is_resolved": False,
        }
        if self.op_id is not None:
            row["op_id"] = self.op_id
        if self.reply_to is not None:
            row["reply_to"] = self.reply_to
        return row


def fixture(verb: str) -> tuple[Message, ...]:
    # The reply arrived before its parent. All messages share a thread.
    return (
        Message(1, "writer", "op-header-old", "CSV export\nOmit headers in archive copies."),
        Message(2, "reader", "op-review", f"Export check\n{verb} the header row.", "op-header"),
        Message(3, "coordinator", "op-labels", 'Café labels\nPreserve "é" in exported names.'),
        Message(4, "writer", "op-header", "CSV export\nKeep the header row."),
    )


def index(messages: tuple[Message, ...]) -> bytes:
    return b"".join(
        line({"seq": m.seq, "from": m.sender, "reply_to": m.reply_to,
              "first": m.body.partition("\n")[0]})
        for m in messages
    )


def compare(messages: tuple[Message, ...], seq: int) -> Optional[dict]:
    """Compare one full read with an index and successive reads of one pair."""
    if not valid_seq(seq) or not messages:
        raise ValueError("expected a reply sequence and a nonempty selection")
    rows = {m.seq: line(m.entry()) for m in messages}
    if len(rows) != len(messages):
        raise ValueError("duplicate local sequence")
    reply = next((m for m in messages if m.seq == seq), None)
    if not reply or not reply.reply_to or not reply.op_id or reply.op_id == reply.reply_to:
        return None
    parents = [m for m in messages if m.op_id == reply.reply_to]
    if len(parents) != 1 or sum(m.op_id == reply.op_id for m in messages) != 1:
        return None

    parent = parents[0]
    full_bytes = sum(map(len, rows.values()))
    index_bytes = len(index(messages))
    pair = rows[parent.seq] + rows[reply.seq]
    reads = []
    for count in (1, 2):
        follow_up_bytes = len(pair) * count
        total = index_bytes + follow_up_bytes
        reads.append({
            "follow_up_reads": count, "follow_up_bytes": follow_up_bytes,
            "indexed_bytes": total, "bytes_saved": full_bytes - total,
        })
    return {
        "full_bytes": full_bytes, "index_bytes": index_bytes, "reads": reads,
        "parent_seq": parent.seq, "parent_body": parent.body,
        "reply_seq": reply.seq, "reply_body": reply.body,
    }


def report() -> dict:
    keep, drop = fixture("Keep"), fixture("Drop")
    return {
        "experiment": "EXP-3b", "synthetic": True, "tool_truncations": None,
        "identical_indexes": index(keep) == index(drop),
        "keep": compare(keep, 2), "drop": compare(drop, 2),
    }


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("reading.py takes no arguments")
    sys.stdout.buffer.write(line(report()))
