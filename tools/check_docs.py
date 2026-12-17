#!/usr/bin/env python3
"""Reusable docs gate for epsilon. Stdlib only.

Checks:
- required files and north-star header blocks (Status:, Scope:, Sources:);
- hard word and line budgets (including README.md, docs/guides/*.md, optional
  crates/README.md, and 602-word allowance for Superseded ADRs);
- single H1 title, banned marketing words, and em/en dashes outside interviews;
- relative file links only (existing target, no #anchors, no .notes/ leaks);
- ADR filename/title numbering, header fields, Status values, section order,
  index parity in docs/adr/README.md, and Accepted-only (ADR NNNN) citations;
- defined [D#], [Q-...], and PR-NN citations, plus zero internal [D#] citations
  in public guides (docs/guides/*.md and crates/README.md).

Output: `ERROR <path>:<line>: <message>`, then one verdict line.
Exit status: 0 on PASS, 1 on FAIL.

Usage: python3 tools/check_docs.py [repo-root]
       python3 tools/check_docs.py --selftest
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

ADR_STATUSES = ("Proposed", "Accepted", "Rejected", "Superseded by")
ADR_SECTIONS = ("## Context", "## Decision", "## Consequences", "## Alternatives considered")
BANNED_WORDS = ("seamless", "robust", "leverage", "world-class", "cutting-edge", "best-in-class")
DASHES = ("\u2014", "\u2013")

REQUIRED_NORTH_STAR = [
    "01-vision.md",
    "02-values.md",
    "03-semantics.md",
    "04-architecture.md",
    "05-tools-and-sessions.md",
    "06-rpc-ssh-and-mcp.md",
    "07-swarms-and-gemini.md",
    "08-verification.md",
    "09-agent-workflow.md",
    "10-roadmap.md",
]

REQUIRED = [
    "README.md",
    "AGENTS.md",
    "CLAUDE.md",
    "docs/README.md",
    "docs/glossary.md",
    "docs/open-questions.md",
    "docs/adr/README.md",
    "docs/adr/template.md",
] + [f"docs/north-star/{name}" for name in REQUIRED_NORTH_STAR]

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
DECISION_CITE_RE = re.compile(r"\[D(\d+)\]")
DECISION_DEF_RE = re.compile(r"^### D(\d+)\.", re.MULTILINE)
QUESTION_CITE_RE = re.compile(r"\[(Q-[A-Z0-9-]+)\]")
QUESTION_DEF_RE = re.compile(r"^### \[(Q-[A-Z0-9-]+)\]", re.MULTILINE)
PROP_CITE_RE = re.compile(r"\b(PR-\d{2})\b")
PROP_DEF_RE = re.compile(r"^\|\s*(PR-\d{2})\s*\|", re.MULTILINE)
ADR_FILE_RE = re.compile(r"^(\d{4})-[a-z0-9-]+\.md$")
ADR_TITLE_RE = re.compile(r"^# ADR (\d{4}): .+")
ADR_ACCEPTED_CITE_RE = re.compile(r"\(ADR (\d{4})\)")
NOTES_LEAK_RE = re.compile(r"\.notes/[A-Za-z0-9._/-]+")
SUPERSEDED_RE = re.compile(r"^Superseded by \d{4}$")


def strip_fenced_code(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    in_fence = False
    for idx, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append((idx, line))
    return out


def word_count(text: str) -> int:
    return len(text.split())


def is_record_doc(rel: str) -> bool:
    return (
        rel.startswith("docs/interviews/")
        or rel.startswith("docs/research/")
        or rel.startswith("docs/adr/verdicts/")
        or rel.startswith("docs/merges/")
    )


def scan_repo(root: Path) -> tuple[list[str], int]:
    errors: list[str] = []

    for req in REQUIRED:
        if not (root / req).is_file():
            errors.append(f"ERROR {req}:1: missing required file")

    md_files: list[Path] = []
    for base in (root / "README.md", root / "AGENTS.md", root / "crates/README.md"):
        if base.is_file():
            md_files.append(base)
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        md_files.extend(sorted(docs_dir.rglob("*.md")))

    defined_decisions: set[str] = set()
    interviews_dir = docs_dir / "interviews"
    if interviews_dir.is_dir():
        for p in sorted(interviews_dir.glob("*.md")):
            defined_decisions.update(DECISION_DEF_RE.findall(p.read_text(encoding="utf-8")))

    defined_questions: set[str] = set()
    oq_path = docs_dir / "open-questions.md"
    if oq_path.is_file():
        defined_questions.update(QUESTION_DEF_RE.findall(oq_path.read_text(encoding="utf-8")))

    defined_props: set[str] = set()
    sem_path = docs_dir / "north-star" / "03-semantics.md"
    if sem_path.is_file():
        defined_props.update(PROP_DEF_RE.findall(sem_path.read_text(encoding="utf-8")))

    adr_dir = docs_dir / "adr"
    adr_statuses: dict[str, str] = {}
    if adr_dir.is_dir():
        for p in sorted(adr_dir.glob("*.md")):
            if p.name in ("README.md", "template.md"):
                continue
            rel = p.relative_to(root).as_posix()
            m = ADR_FILE_RE.match(p.name)
            if not m:
                errors.append(f"ERROR {rel}:1: ADR filename must match NNNN-kebab-title.md")
                continue
            num = m.group(1)
            text = p.read_text(encoding="utf-8")
            lines = text.splitlines()
            if not lines or not ADR_TITLE_RE.match(lines[0]):
                errors.append(f"ERROR {rel}:1: ADR title must match '# ADR NNNN: <Title>'")
            elif ADR_TITLE_RE.match(lines[0]).group(1) != num:
                errors.append(f"ERROR {rel}:1: ADR title number != filename {num}")
            header = "\n".join(lines[:12])
            for field in ("- Date:", "- Status:", "- Decided by:", "- Related:"):
                if field not in header:
                    errors.append(f"ERROR {rel}:1: missing ADR header field '{field}'")
            m_st = re.search(r"^- Status:\s*(.+)$", header, re.MULTILINE)
            status = m_st.group(1).strip() if m_st else ""
            if status and not any(status == s or status.startswith("Superseded by ") for s in ADR_STATUSES):
                errors.append(f"ERROR {rel}:1: invalid ADR status '{status}'")
            adr_statuses[num] = status
            limit = 602 if SUPERSEDED_RE.match(status) else 600
            wc = word_count(text)
            if wc > limit:
                errors.append(f"ERROR {rel}:1: word count {wc} exceeds ADR budget {limit}")
            positions = []
            for sec in ADR_SECTIONS:
                pos = text.find(f"\n{sec}")
                if pos < 0:
                    errors.append(f"ERROR {rel}:1: missing ADR section '{sec}'")
                else:
                    positions.append(pos)
            if len(positions) == len(ADR_SECTIONS) and positions != sorted(positions):
                errors.append(f"ERROR {rel}:1: ADR sections out of order")

    adr_readme = adr_dir / "README.md"
    if adr_readme.is_file():
        indexed: dict[str, str] = {}
        for line in adr_readme.read_text(encoding="utf-8").splitlines():
            m_row = re.match(r"^\|\s*\[(\d{4})\]\(([^)]+)\)\s*\|[^|]+\|\s*([^|]+?)\s*\|", line)
            if m_row:
                indexed[m_row.group(1)] = m_row.group(3).strip()
        for num, st in adr_statuses.items():
            if num not in indexed:
                errors.append(f"ERROR docs/adr/README.md:1: ADR {num} missing from index")
            elif st and indexed[num] != st:
                errors.append(
                    f"ERROR docs/adr/README.md:1: ADR {num} index status '{indexed[num]}' != file status '{st}'"
                )

    for p in md_files:
        rel = p.relative_to(root).as_posix()
        text = p.read_text(encoding="utf-8")
        lines = text.splitlines()
        wc = word_count(text)

        if rel == "README.md" and wc > 1200:
            errors.append(f"ERROR {rel}:1: word count {wc} exceeds budget 1200")
        elif rel == "AGENTS.md" and len(lines) > 120:
            errors.append(f"ERROR {rel}:1: line count {len(lines)} exceeds budget 120")
        elif rel == "crates/README.md" and wc > 2000:
            errors.append(f"ERROR {rel}:1: word count {wc} exceeds budget 2000")
        elif rel == "docs/README.md" and wc > 600:
            errors.append(f"ERROR {rel}:1: word count {wc} exceeds budget 600")
        elif rel == "docs/glossary.md" and wc > 1500:
            errors.append(f"ERROR {rel}:1: word count {wc} exceeds budget 1500")
        elif rel.startswith("docs/guides/") and wc > 3000:
            errors.append(f"ERROR {rel}:1: word count {wc} exceeds budget 3000")
        elif rel.startswith("docs/north-star/"):
            lim = 2400 if p.name in ("03-semantics.md", "08-verification.md") else 1600
            if wc > lim:
                errors.append(f"ERROR {rel}:1: word count {wc} exceeds budget {lim}")
            head = "\n".join(lines[:12])
            for h in ("Status:", "Scope:", "Sources:"):
                if h not in head:
                    errors.append(f"ERROR {rel}:1: north-star doc missing '{h}' header")
        elif rel.startswith("docs/research/") and wc > 2800:
            errors.append(f"ERROR {rel}:1: word count {wc} exceeds budget 2800")
        elif rel.startswith("docs/adr/verdicts/") and wc > 600:
            errors.append(f"ERROR {rel}:1: verdict word count {wc} exceeds budget 600")

        non_code = strip_fenced_code(text)
        h1_lines = [ln for ln, c in non_code if re.match(r"^# ", c)]
        if len(h1_lines) != 1:
            errors.append(f"ERROR {rel}:1: expected 1 '# ' title, found {len(h1_lines)}")

        is_interview = rel.startswith("docs/interviews/")
        is_public_guide = rel.startswith("docs/guides/") or rel == "crates/README.md"
        is_frozen_adr = (
            rel.startswith("docs/adr/")
            and p.name not in ("README.md", "template.md")
            and adr_statuses.get(p.name[:4], "Proposed") != "Proposed"
        )
        in_closed_oq = False
        for ln, content in non_code:
            if rel == "docs/open-questions.md" and content.strip() == "## Closed":
                in_closed_oq = True
            if not is_interview:
                lower = content.lower()
                for bw in BANNED_WORDS:
                    if re.search(rf"\b{re.escape(bw)}\b", lower):
                        errors.append(f"ERROR {rel}:{ln}: banned word '{bw}'")
                for dash in DASHES:
                    if dash in content:
                        errors.append(f"ERROR {rel}:{ln}: banned em/en dash")
            if not is_record_doc(rel) and NOTES_LEAK_RE.search(content):
                errors.append(f"ERROR {rel}:{ln}: live doc cites untracked .notes/ path")
            for m_link in LINK_RE.finditer(content):
                target = m_link.group(1).strip()
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                if "#" in target:
                    errors.append(f"ERROR {rel}:{ln}: link '{target}' uses heading anchor")
                    continue
                if target.startswith("/"):
                    errors.append(f"ERROR {rel}:{ln}: link '{target}' must be relative")
                    continue
                if not (p.parent / target).resolve().exists():
                    errors.append(f"ERROR {rel}:{ln}: broken relative link '{target}'")
            if rel != "docs/adr/template.md":
                for d_id in DECISION_CITE_RE.findall(content):
                    if is_public_guide:
                        errors.append(
                            f"ERROR {rel}:{ln}: public guide must not cite internal decision [D{d_id}]"
                        )
                    elif defined_decisions and d_id not in defined_decisions:
                        errors.append(f"ERROR {rel}:{ln}: unknown decision citation [D{d_id}]")
                for q_id in QUESTION_CITE_RE.findall(content):
                    if defined_questions and q_id not in defined_questions:
                        errors.append(f"ERROR {rel}:{ln}: unknown open question [{q_id}]")
                for pr_id in PROP_CITE_RE.findall(content):
                    if defined_props and pr_id not in defined_props:
                        errors.append(f"ERROR {rel}:{ln}: unknown property {pr_id}")
                if not is_record_doc(rel) and not is_frozen_adr and not in_closed_oq:
                    for adr_num in ADR_ACCEPTED_CITE_RE.findall(content):
                        if adr_statuses.get(adr_num) != "Accepted":
                            errors.append(
                                f"ERROR {rel}:{ln}: '(ADR {adr_num})' cites non-Accepted ADR"
                            )

    return errors, len(md_files)


def selftest() -> list[str]:
    failures: list[str] = []

    def make_clean(tmp: Path) -> None:
        (tmp / "docs/north-star").mkdir(parents=True)
        (tmp / "docs/adr").mkdir(parents=True)
        (tmp / "docs/interviews").mkdir(parents=True)
        (tmp / "README.md").write_text("# proj\n", encoding="utf-8")
        (tmp / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
        (tmp / "CLAUDE.md").write_text("@AGENTS.md\n", encoding="utf-8")
        (tmp / "docs/README.md").write_text("# Docs\n", encoding="utf-8")
        (tmp / "docs/glossary.md").write_text("# Glossary\n", encoding="utf-8")
        (tmp / "docs/open-questions.md").write_text("# Open\n\n### [Q-ONE] Q\n", encoding="utf-8")
        (tmp / "docs/interviews/2026-01-01-founding.md").write_text("# Interview\n\n### D1. X\n", encoding="utf-8")
        (tmp / "docs/adr/template.md").write_text("# ADR NNNN: T\n", encoding="utf-8")
        (tmp / "docs/adr/README.md").write_text(
            "# ADRs\n\n| ADR | Title | Status | Decided by |\n| --- | --- | --- | --- |\n"
            "| [0001](0001-one.md) | One | Accepted | Owner [D1] |\n",
            encoding="utf-8",
        )
        (tmp / "docs/adr/0001-one.md").write_text(
            "# ADR 0001: One\n\n- Date: 2026-01-01\n- Status: Accepted\n- Decided by: Owner [D1]\n- Related: none\n\n"
            "## Context\nC\n\n## Decision\nD\n\n## Consequences\nQ\n\n## Alternatives considered\nA\n",
            encoding="utf-8",
        )
        for name in REQUIRED_NORTH_STAR:
            extra = "\n| PR-01 | Prop |\n" if name == "03-semantics.md" else ""
            (tmp / "docs/north-star" / name).write_text(
                f"# {name}\n\nStatus: Draft\nScope: S\nSources: [D1]\n{extra}",
                encoding="utf-8",
            )

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        make_clean(root)
        errs, _ = scan_repo(root)
        if errs:
            failures.append(f"clean tree failed: {errs}")

    def write_file(path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        make_clean(root)
        write_file(root / "docs/guides/quickstart.md", "# Quickstart\n\nClean guide.\n")
        write_file(root / "crates/README.md", "# Crates\n\nClean crates index.\n")
        errs, _ = scan_repo(root)
        if errs:
            failures.append(f"clean tree with public guides failed: {errs}")

    planted = [
        (
            "banned word",
            lambda r: write_file(r / "README.md", "# proj\n\nA seamless system.\n"),
            "banned word 'seamless'",
        ),
        (
            "anchor link",
            lambda r: write_file(r / "README.md", "# proj\n\n[x](docs/README.md#top)\n"),
            "uses heading anchor",
        ),
        (
            "unknown decision",
            lambda r: write_file(r / "README.md", "# proj\n\nSee [D99].\n"),
            "unknown decision citation [D99]",
        ),
        (
            "over budget README",
            lambda r: write_file(r / "README.md", "# proj\n\n" + "word " * 1205 + "\n"),
            "exceeds budget 1200",
        ),
        (
            "over budget guide",
            lambda r: write_file(r / "docs/guides/quickstart.md", "# Quickstart\n\n" + "word " * 3005 + "\n"),
            "exceeds budget 3000",
        ),
        (
            "over budget crates README",
            lambda r: write_file(r / "crates/README.md", "# Crates\n\n" + "word " * 2005 + "\n"),
            "exceeds budget 2000",
        ),
        (
            "internal decision in guide",
            lambda r: write_file(r / "docs/guides/quickstart.md", "# Quickstart\n\nSee [D1].\n"),
            "public guide must not cite internal decision [D1]",
        ),
        (
            "broken link in crates README",
            lambda r: write_file(r / "crates/README.md", "# Crates\n\n[x](missing.md)\n"),
            "broken relative link 'missing.md'",
        ),
        (
            "internal decision in crates README",
            lambda r: write_file(r / "crates/README.md", "# Crates\n\nSee [D1].\n"),
            "public guide must not cite internal decision [D1]",
        ),
    ]
    for label, mutate, expected in planted:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            make_clean(root)
            mutate(root)
            errs, _ = scan_repo(root)
            if not any(expected in e for e in errs):
                failures.append(f"planted case '{label}' did not emit '{expected}' (got: {errs})")

    return failures


def main(argv: list[str]) -> int:
    st_failures = selftest()
    if len(argv) > 1 and argv[1] == "--selftest":
        for f in st_failures:
            print(f"ERROR tools/check_docs.py:0: {f}")
        print(f"docs-check-selftest: {'FAIL' if st_failures else 'PASS'}")
        return 1 if st_failures else 0
    root = Path(argv[1]).resolve() if len(argv) > 1 else Path(__file__).resolve().parent.parent
    errs, count = scan_repo(root)
    all_errs = [f"ERROR tools/check_docs.py:0: {f}" for f in st_failures] + errs
    for e in all_errs:
        print(e)
    if all_errs:
        print(f"docs-check: FAIL ({len(all_errs)} errors, {count} files)")
        return 1
    print(f"docs-check: PASS ({count} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
