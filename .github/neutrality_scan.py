#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Neutrality gate — fail the build if reserved vocabulary appears in this repo.

This repository is a neutral public surface. A small set of concepts is
reserved and must not appear here. The reserved list is deliberately NOT stored
in this repository — a public gate that enumerated the terms would itself
disclose them. Instead the list is supplied at run time via the
``NEUTRALITY_TERMS`` repository secret, and this script is pure matching logic
parameterized by that secret.

Fail-closed: if the secret is absent/empty the gate errors (exit 2) rather than
passing silently — a missing list must never read as "clean".

Secret schema (JSON):
    {"substring": [...], "word": [...], "allow_phrases": [...]}
  - substring   : matched case-insensitively anywhere
  - word        : matched case-insensitively at word boundaries (low-collision
                  short names that must not false-positive inside other words)
  - allow_phrases: already-public sentences that legitimately carry a token; a
                  match is exempt ONLY when it falls inside the span of such a
                  phrase on the same line — not every occurrence of the token on
                  the line (two-occurrence fix: track spans, not just presence).

Reading: only regular files inside the scanned root are read. A path whose
own name or any parent directory is a symbolic link, or that resolves outside
the root, is skipped and never opened. The root is untrusted content on a fork
run, and a link could otherwise point the scanner at a file outside it.

Output redaction: matched terms are printed only when ``NEUTRALITY_REVEAL`` is
set to a truthy value (``1``, ``true``, ``yes``, ``on``). Otherwise, ``false``
included, a failing run prints one constant verdict: no term, path, line or
count. Opt in on a local run only. CI never does: the workflow pins it to
``"false"`` on every event, because the Actions log is public and GitHub masks
only the whole ``NEUTRALITY_TERMS`` value, not each term this script parses out
of it; and on a GitHub Actions runner the opt-in is ignored altogether. For
the detail behind a red CI run, run the scanner locally with
``NEUTRALITY_REVEAL=1`` and the term list in ``NEUTRALITY_TERMS``, in CI's
layout: for a pull request, the PR's base commit's scanner over the PR head
checked out separately; for a push or dispatch run, the triggering commit's
own scanner over itself. Never run a PR checkout's own scanner with a real
term list (the workflow header has the steps).

Usage: python .github/neutrality_scan.py [ROOT=.]
       python .github/neutrality_scan.py --self-test
Exit 0 = clean; 1 = reserved vocabulary found (file:line only with
NEUTRALITY_REVEAL truthy, on a local run); 2 = misconfig.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SCAN_SUFFIXES = (
    ".html", ".py", ".go", ".rs", ".md", ".rst", ".txt", ".xml", ".toml",
    ".cfg", ".yml", ".yaml", ".json",
)

#: The whole output of a failing scan without the reveal opt-in, which is every
#: CI run. It is constant so the public log carries nothing that varies with the
#: scanned content.
CI_VERDICT = (
    "neutrality: content check failed. Details are withheld in CI; run "
    ".github/neutrality_scan.py locally with NEUTRALITY_REVEAL=1 and the term "
    "list in NEUTRALITY_TERMS to see them (for a pull request, the base "
    "commit's scanner over the PR head; see the neutrality workflow header)."
)

#: The workflow that runs this scanner in CI, checked by the self-test. In CI
#: the self-test runs from the base checkout, so it checks base's workflow.
WORKFLOW_PATH = Path(__file__).resolve().parent / "workflows" / "neutrality.yml"


def _load_config() -> tuple[re.Pattern[str], tuple[str, ...]]:
    raw = os.environ.get("NEUTRALITY_TERMS", "").strip()
    if not raw:
        print(
            "error: NEUTRALITY_TERMS secret is empty or unset. The neutrality "
            "gate is fail-closed — configure the repository secret. (On fork PRs "
            "secrets are withheld by design; run this gate on same-repo PRs.)",
            file=sys.stderr,
        )
        raise SystemExit(2)
    try:
        cfg = json.loads(raw)
        if isinstance(cfg, str):
            # Some secret-setting paths double-encode the JSON (the secret's
            # raw value is a JSON string literal containing the real object).
            # One extra decode recovers the intended dict; anything else past
            # that is a genuine config error, not a shape we paper over.
            cfg = json.loads(cfg)
    except json.JSONDecodeError as exc:
        print(f"error: NEUTRALITY_TERMS is not valid JSON: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if not isinstance(cfg, dict):
        print(
            f"error: NEUTRALITY_TERMS must decode to a JSON object, got {type(cfg).__name__}.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    substring = tuple(cfg.get("substring", ()))
    word = tuple(cfg.get("word", ()))
    allow = tuple(p.lower() for p in cfg.get("allow_phrases", ()))
    if not substring and not word:
        print("error: NEUTRALITY_TERMS carries no terms.", file=sys.stderr)
        raise SystemExit(2)
    parts = [re.escape(t) for t in substring]
    parts += [r"\b" + re.escape(t) + r"\b" for t in word]
    return re.compile("|".join(parts), re.IGNORECASE), allow


def _line_offenders(line: str, pattern: re.Pattern[str], allow: tuple[str, ...]) -> list[str]:
    """Return reserved-vocabulary hits in *line* that are NOT inside an allow-phrase span.

    Each allow-phrase match creates a character span [start, end) over the
    lowercased line.  A vocabulary hit is exempt only when its entire span falls
    inside one of those allow-phrase spans.  Two occurrences of the same term on
    one line are therefore handled correctly: one inside a phrase → exempt, one
    outside → flagged.
    """
    line_lower = line.lower()

    # Collect all allow-phrase spans (case-insensitive, over lowercased line).
    allow_spans: list[tuple[int, int]] = []
    for phrase in allow:
        start = 0
        while True:
            pos = line_lower.find(phrase, start)
            if pos < 0:
                break
            allow_spans.append((pos, pos + len(phrase)))
            start = pos + 1  # allow overlapping phrase matches

    hits: list[str] = []
    for m in pattern.finditer(line):
        ms, me = m.start(), m.end()
        # Exempt only if this hit's span is fully contained within an allow span.
        if any(s <= ms and me <= e for s, e in allow_spans):
            continue
        hits.append(m.group(0))
    return hits


_MARKDOWN_SOURCE_COMMENT_RE = re.compile(
    r"<!--\s*##markdown-source:.*?-->", re.DOTALL
)


def _strip_generated_comments(text: str) -> str:
    """Strip kramdown-rfc's compressed+base64 markdown-source echo.

    xml2rfc/kramdown-rfc embeds the original .md source, gzip+base64
    encoded, in a ``<!-- ##markdown-source: ... -->`` comment for
    round-trip tooling. That blob is opaque binary data reflected through
    base64's limited alphabet, so it can coincidentally spell a reserved
    substring nowhere present in the actual .md source, which is scanned
    directly and is already the authoritative text. Strip the blob before
    matching so the gate can't fire on its own compression noise.
    """
    return _MARKDOWN_SOURCE_COMMENT_RE.sub("", text)


def _git_tracked_files(root: Path) -> list[Path] | None:
    """Every tracked path, exactly. ``-z`` separates names with NUL and never
    quotes them: without it, a name holding a non-ASCII character, a newline
    or a quote comes back quoted, names no file, and would be skipped."""
    r = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True)
    if r.returncode != 0:
        return None
    return [root / os.fsdecode(f) for f in r.stdout.split(b"\0") if f]


def _read_regular_file(root: Path, path: Path) -> str | None:
    """The text of *path* when it is safe to read, else ``None``.

    Safe means: no component from *root* down to *path* is a symbolic link, the
    resolved path is inside the resolved *root*, and it is a regular file. The
    file is opened without following a link at its last component, and checked
    again after opening, so a link swapped in after the checks is not followed
    either.
    """
    try:
        rel = path.relative_to(root)
    except ValueError:
        return None
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            return None
    try:
        if not path.resolve().is_relative_to(root.resolve()):
            return None
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _reveal_matches() -> bool:
    """Whether matched terms may be printed verbatim.

    Redaction is the DEFAULT, and the caller must opt in. The reserved list is
    withheld from this repository precisely so that it is not public; echoing a
    matched term back into a build log republishes the very thing the gate
    exists to protect. The workflow never gives a fork the term list, but if
    an untrusted run ever reached this scan, an outsider could recover the list
    one term at a time by submitting a wordlist and reading the output. Actions' log
    masking does not help here: it masks the whole ``NEUTRALITY_TERMS`` JSON
    payload, not the individual terms this script parses out and re-emits.

    Redaction of the term alone is not sufficient. ``path:line`` on a fork run
    describes content the SUBMITTER wrote, so a stranger can submit one candidate
    per line and read the reserved list out of the line numbers in the public log
    — a faster oracle than the per-term one it replaced. So an untrusted run emits
    the verdict and NOTHING that varies with the input: no path, no line, no count.
    That leaves one bit per pull request, which is irreducible for any gate that
    reports a verdict to an untrusted contributor, and is visible to a human each
    time.

    The same holds for a trusted run (push, workflow_dispatch, a same-repository
    pull request): its Actions log is public too, so CI never opts in. The
    workflow pins ``NEUTRALITY_REVEAL`` to ``"false"`` on every event, and the
    self-test checks that pin. As a second guard, the opt-in is ignored on any
    GitHub Actions runner (``GITHUB_ACTIONS=true``, which the runner always
    sets), so a later pull request that accidentally drops the pin still runs
    this trusted base scanner with redacted output. The only intended opt-in is
    a maintainer's local run, with the term list supplied locally.

    These two checks are the security boundary for the log. The variable reads
    as a convenience toggle and is not one.
    """
    if os.environ.get("GITHUB_ACTIONS", "").strip().lower() == "true":
        return False
    return os.environ.get("NEUTRALITY_REVEAL", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def scan(
    root: Path,
    pattern: re.Pattern[str],
    allow: tuple[str, ...],
    reveal: bool | None = None,
) -> list[str]:
    if reveal is None:
        reveal = _reveal_matches()
    tracked = _git_tracked_files(root)
    candidates: list[Path] = tracked if tracked is not None else sorted(root.rglob("*"))
    offenders: list[str] = []
    for path in candidates:
        path = Path(path)
        if path.suffix.lower() not in SCAN_SUFFIXES or ".git/" in str(path):
            continue
        text = _read_regular_file(root, path)
        if text is None:
            continue
        text = _strip_generated_comments(text)
        for i, line in enumerate(text.splitlines(), 1):
            hits = _line_offenders(line, pattern, allow)
            if not hits:
                continue
            rel = path.relative_to(root)
            if reveal:
                offenders.extend(f"{rel}:{i}: {tok!r}" for tok in hits)
            else:
                n = len(hits)
                offenders.append(
                    f"{rel}:{i}: {n} reserved term{'' if n == 1 else 's'} (redacted)"
                )
    return offenders


#: The workflow `run:` line that runs this scanner over content: the
#: interpreter, this script (CI runs base's copy, ``base/.github/...``) and the
#: step's scan root, nothing else.
_SCAN_RUN_RE = re.compile(
    r'\s*run:\s*python3?\s+(?:base/)?\.github/neutrality_scan\.py\s+"\$SCAN_ROOT"\s*(?:#.*)?$'
)
#: The self-test invocation, the only other line allowed to name the scanner.
_SELF_TEST_RUN_RE = re.compile(
    r"\s*run:\s*python3?\s+(?:base/)?\.github/neutrality_scan\.py\s+--self-test\s*(?:#.*)?$"
)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _is_code(line: str) -> bool:
    return bool(line.strip()) and not line.lstrip().startswith("#")


def _check_workflow_reveal_pin(workflow: Path) -> list[str]:
    """Problems with the reveal pin in *workflow*; empty when it is correct.

    Correct means: ``NEUTRALITY_REVEAL`` appears exactly once in the file as a
    key, with the literal value ``"false"``, in the block ``env:`` mapping of
    the one step whose ``run:`` invokes this scanner over content. A line scan
    rather than a YAML parse, since the CI job installs no YAML library;
    requiring the key inside that step's block ``env:`` keeps a pin under
    another step, the job or the workflow from passing.
    """
    try:
        lines = workflow.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [f"workflow-pin check: cannot read {workflow}: {exc}"]
    # Every non-comment mention counts (a quoted key, an inline mapping, a
    # shell assignment in a run: line), so any second way to set it fails.
    mentions = [i for i, line in enumerate(lines)
                if _is_code(line) and "NEUTRALITY_REVEAL" in line]
    if len(mentions) != 1:
        return [(f"workflow-pin check: expected NEUTRALITY_REVEAL exactly once in "
                 f"{workflow.name}, found {len(mentions)}")]
    idx = mentions[0]
    if not re.match(r"\s*NEUTRALITY_REVEAL\s*:", lines[idx]):
        return ["workflow-pin check: NEUTRALITY_REVEAL is not a plain env key"]
    key_indent = _indent(lines[idx])
    value = lines[idx].split(":", 1)[1].split(" #", 1)[0].strip()
    if value != '"false"':
        return [(f"workflow-pin check: NEUTRALITY_REVEAL must be the literal "
                 f'"false", found {value!r}')]
    # Walk up to the owning mapping: the nearest shallower line must be a block
    # `env:`, and the nearest line above that, shallower or opening a list item,
    # must open the step that holds it.
    env_idx = next((j for j in range(idx - 1, -1, -1)
                    if _is_code(lines[j]) and _indent(lines[j]) < key_indent), None)
    if env_idx is None or lines[env_idx].strip() != "env:":
        return ["workflow-pin check: NEUTRALITY_REVEAL is not under a block env: mapping"]
    env_indent = _indent(lines[env_idx])
    step_idx = next((j for j in range(env_idx - 1, -1, -1) if _is_code(lines[j])
                     and (_indent(lines[j]) < env_indent
                          or lines[j].lstrip().startswith("- "))), None)
    step_end = next((j for j in range(env_idx + 1, len(lines))
                     if _is_code(lines[j]) and _indent(lines[j]) < env_indent), len(lines))
    # The scan is the one `run:` that invokes this scanner on content (not its
    # self-test); it must sit in the same step as the pin.
    # Fail closed on anything unrecognized: every non-comment line naming the
    # scanner must be either the self-test run or the one scan run, and the scan
    # run must be a direct key of the pinned step (a sibling of its env:), not
    # text inside a block scalar.
    scan_runs = [j for j, line in enumerate(lines) if _SCAN_RUN_RE.match(line)]
    others = [j for j, line in enumerate(lines)
              if _is_code(line) and "neutrality_scan" in line
              and j not in scan_runs and not _SELF_TEST_RUN_RE.match(line)]
    if len(scan_runs) != 1 or others:
        return [(f"workflow-pin check: expected exactly one direct scan run: and no "
                 f"other use of the scanner, found {len(scan_runs)} scan line(s) and "
                 f"{len(others)} other line(s)")]
    if not (step_idx is not None and lines[step_idx].lstrip().startswith("- ")
            and step_idx < scan_runs[0] < step_end
            and _indent(lines[scan_runs[0]]) == env_indent):
        return [("workflow-pin check: NEUTRALITY_REVEAL is not in the env: of the "
                 "step that runs the scan")]
    return []


def _run_self_tests() -> None:
    """Anton two-occurrence test: span-based allow-phrase exemption.

    One occurrence of the term inside the allow-phrase span → exempt.
    One occurrence outside → flagged.  Both on the same line.
    """
    errors: list[str] = []
    pattern = re.compile(r"reserved", re.IGNORECASE)
    allow: tuple[str, ...] = ("use of reserved keyword",)

    # Occurrence entirely outside any allow-phrase → must be flagged.
    line1 = "reserved word found here"
    hits1 = _line_offenders(line1, pattern, allow)
    if hits1 != ["reserved"]:
        errors.append(
            f"two-occurrence test 1 failed: expected ['reserved'], got {hits1!r}"
        )

    # Occurrence inside the allow-phrase → must be exempt.
    line2 = "see use of reserved keyword in docs"
    hits2 = _line_offenders(line2, pattern, allow)
    if hits2 != []:
        errors.append(
            f"two-occurrence test 2 failed: expected [], got {hits2!r}"
        )

    # Two occurrences on the same line: one inside the phrase (exempt), one outside (flagged).
    line3 = "reserved is bad but use of reserved keyword is documented"
    hits3 = _line_offenders(line3, pattern, allow)
    if len(hits3) != 1 or hits3[0].lower() != "reserved":
        errors.append(
            f"two-occurrence test 3 failed: expected exactly one 'reserved', got {hits3!r}"
        )

    # kramdown-rfc markdown-source comment: a reserved term that appears only
    # inside the compressed/base64 echo must NOT be flagged; the same term in
    # real content, outside the comment, still must be.
    pattern2 = re.compile(r"reserved", re.IGNORECASE)
    doc = (
        "real content before\n"
        "<!-- ##markdown-source:\n"
        "b64noisereservedmorenoise\n"
        "-->\n"
        "reserved appears here in real content\n"
    )
    stripped = _strip_generated_comments(doc)
    if "reservedmorenoise" in stripped:
        errors.append(
            "markdown-source comment test failed: blob text survived stripping"
        )
    hits4 = [
        tok
        for line in stripped.splitlines()
        for tok in _line_offenders(line, pattern2, ())
    ]
    if hits4 != ["reserved"]:
        errors.append(
            f"markdown-source comment test failed: expected exactly one "
            f"real-content 'reserved' hit after stripping, got {hits4!r}"
        )

    # Redaction: the matched term must never appear in redacted output, and
    # must appear when the caller explicitly opts in. Run against a real tree
    # rather than _line_offenders, since scan() is what formats the output.
    # The stand-in term must not collide with the wording of the redaction
    # label itself, or "term absent from the output" cannot be asserted.
    secret_term = "zzsecretterm"
    pattern3 = re.compile(re.escape(secret_term), re.IGNORECASE)

    with tempfile.TemporaryDirectory() as td:
        troot = Path(td)
        (troot / "doc.md").write_text(
            f"{secret_term} here\nclean line\n{secret_term} and {secret_term}\n",
            encoding="utf-8",
        )

        redacted = scan(troot, pattern3, (), reveal=False)
        if any(secret_term in o.lower() for o in redacted):
            errors.append(
                f"redaction test failed: matched term echoed in redacted "
                f"output: {redacted!r}"
            )
        if redacted != [
            "doc.md:1: 1 reserved term (redacted)",
            "doc.md:3: 2 reserved terms (redacted)",
        ]:
            errors.append(
                f"redaction test failed: expected path:line + per-line count, "
                f"got {redacted!r}"
            )

        # The default path, with no reveal argument and no env set, is the one
        # a fork run actually takes — assert it directly. Passing reveal=False
        # above only proves the formatting branch, not that it is the default.
        prior = os.environ.pop("NEUTRALITY_REVEAL", None)
        try:
            defaulted = scan(troot, pattern3, ())
        finally:
            if prior is not None:
                os.environ["NEUTRALITY_REVEAL"] = prior
        if defaulted != redacted:
            errors.append(
                f"redaction-default test failed: with NEUTRALITY_REVEAL unset "
                f"scan() must redact, got {defaulted!r}"
            )

        revealed = scan(troot, pattern3, (), reveal=True)
        if revealed != [f"doc.md:1: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'"]:
            errors.append(
                f"reveal test failed: expected one entry per hit with the term, "
                f"got {revealed!r}"
            )

    # Default must be redacted: an unset NEUTRALITY_REVEAL is the untrusted
    # case, and this is the assertion that keeps redaction opt-in rather than
    # opt-out if the env plumbing is ever changed.
    # On a GitHub Actions runner no value opts in.
    for actions, value, expected in (
        (None, "", False), (None, "0", False), (None, "no", False),
        (None, "false", False),
        (None, "1", True), (None, "true", True), (None, "YES", True),
        ("true", "1", False), ("true", "true", False), ("false", "1", True),
    ):
        prior = os.environ.get("NEUTRALITY_REVEAL")
        prior_actions = os.environ.get("GITHUB_ACTIONS")
        try:
            for var, val in (("NEUTRALITY_REVEAL", value), ("GITHUB_ACTIONS", actions)):
                if val:
                    os.environ[var] = val
                else:
                    os.environ.pop(var, None)
            if _reveal_matches() is not expected:
                errors.append(
                    f"reveal-env test failed: NEUTRALITY_REVEAL={value!r} with "
                    f"GITHUB_ACTIONS={actions!r} should be {expected}"
                )
        finally:
            for var, val in (("NEUTRALITY_REVEAL", prior), ("GITHUB_ACTIONS", prior_actions)):
                if val is None:
                    os.environ.pop(var, None)
                else:
                    os.environ[var] = val

    # CI output carries NOTHING that varies with the input. Redacting the term
    # is not enough: path:line describes the scanned content, so one candidate
    # per line turns the log into a per-line oracle. This asserts the whole-run
    # output (stdout and stderr), not scan()'s return value, because the process
    # output is what the log actually sees. It covers both forms without the
    # opt-in: the variable unset, and the literal "false" the workflow sets on
    # every CI run. The scanner runs as a child process, as in CI, so a write
    # that bypasses sys.stdout or sys.stderr (to the file descriptor, or from a
    # subprocess) is caught as well.
    # A third case: the opt-in set on a GitHub Actions runner, as when a later
    # pull request drops the workflow pin, must print the same verdict.
    for reveal_env, actions in ((None, None), ("false", None), ("1", "true")):
        label = "unset" if reveal_env is None else repr(reveal_env)
        if actions:
            label += " on a GitHub Actions runner"
        with tempfile.TemporaryDirectory() as td:
            troot = Path(td) / "first"
            troot.mkdir()
            (troot / "secretfile.md").write_text(
                f"clean line\n{secret_term} here\nclean\n", encoding="utf-8"
            )
            # A second tree differing in filename, line number and hit count
            # must produce byte-identical output. This catches leaks nobody
            # thought to enumerate, which a list of forbidden substrings cannot.
            other = Path(td) / "second"
            other.mkdir()
            (other / "wholly-different-name.md").write_text(
                f"{secret_term}\n{secret_term} and {secret_term}\n",
                encoding="utf-8",
            )
            env = {k: v for k, v in os.environ.items()
                   if k not in ("NEUTRALITY_REVEAL", "GITHUB_ACTIONS")}
            env["NEUTRALITY_TERMS"] = json.dumps({"substring": [secret_term]})
            if reveal_env is not None:
                env["NEUTRALITY_REVEAL"] = reveal_env
            if actions is not None:
                env["GITHUB_ACTIONS"] = actions
            for tree in (troot, other):
                r = subprocess.run(
                    [sys.executable, "-I", str(Path(__file__).resolve()), str(tree)],
                    env=env, capture_output=True, text=True, check=False,
                )
                where = f"CI-output test (NEUTRALITY_REVEAL {label}, {tree.name})"
                if r.returncode != 1:
                    errors.append(f"{where}: expected exit 1, got {r.returncode}")
                if r.stdout != CI_VERDICT + "\n":
                    errors.append(
                        f"{where}: stdout must be exactly the constant verdict, "
                        f"got {r.stdout!r}"
                    )
                if r.stderr:
                    errors.append(f"{where}: stderr must be empty, got {r.stderr!r}")
    if secret_term in CI_VERDICT.lower():
        errors.append("CI-output test failed: the verdict itself names the stand-in term")

    # The CI decision lives in the workflow: the scan step must pin the opt-in
    # to the literal "false" on every event, never compute it.
    errors.extend(_check_workflow_reveal_pin(WORKFLOW_PATH))
    good = (
        "jobs:\n  neutrality:\n    steps:\n"
        "      - name: Neutrality scanner self-test\n"
        "        run: python base/.github/neutrality_scan.py --self-test\n"
        "      - name: Reserved-vocabulary neutrality scan (term list from secret)\n"
        "        env:\n"
        "          SCAN_ROOT: pr\n"
        "          # a comment between keys\n"
        "          NEUTRALITY_REVEAL: \"false\"\n"
        "        # a comment before run\n"
        "        run: python base/.github/neutrality_scan.py \"$SCAN_ROOT\"\n"
    )
    pin = '          NEUTRALITY_REVEAL: "false"\n'
    unpinned = good.replace(pin, "")
    for name, text, should_pass in (
        ("base/ invocation", good, True),
        ("plain .github/ invocation", good.replace("base/.github/", ".github/"), True),
        ("computed expression",
         good.replace('"false"', "${{ github.event_name != 'pull_request' }}"), False),
        ("literal true", good.replace('"false"', '"true"'), False),
        ("unquoted false", good.replace('"false"', "false"), False),
        ("key missing", unpinned, False),
        ("pin at workflow level only", 'env:\n  NEUTRALITY_REVEAL: "false"\n' + unpinned, False),
        ("pin at job level only",
         unpinned.replace("    steps:\n", '    env:\n      NEUTRALITY_REVEAL: "false"\n    steps:\n'),
         False),
        ("duplicate on another step",
         good + '      - name: Other\n        env:\n          NEUTRALITY_REVEAL: "1"\n'
                '        run: echo hi\n', False),
        ("duplicate false on the same step", good.replace(pin, pin + pin), False),
        ("pin only on the self-test step",
         unpinned.replace("      - name: Neutrality scanner self-test\n",
                          "      - name: Neutrality scanner self-test\n        env:\n" + pin),
         False),
        ("pin on a step that only mentions the scanner, scan elsewhere",
         good.replace('python base/.github/neutrality_scan.py "$SCAN_ROOT"',
                      'echo "see python base/.github/neutrality_scan.py"')
         + "      - name: Scan\n        run: python base/.github/neutrality_scan.py pr\n",
         False),
        ("quoted second key on another step",
         good + '      - name: Other\n        env:\n          "NEUTRALITY_REVEAL": "1"\n'
                '        run: echo hi\n', False),
        ("shell assignment on another step",
         good + "      - name: Other\n        run: NEUTRALITY_REVEAL=1 echo hi\n", False),
        ("scan of a .py.bak copy",
         good.replace('neutrality_scan.py \"$SCAN_ROOT\"', 'neutrality_scan.py.bak \"$SCAN_ROOT\"'),
         False),
        ("scan run only as text inside a block scalar of the pinned step",
         good.replace('        run: python base/.github/neutrality_scan.py "$SCAN_ROOT"\n',
                      '        run: |\n          echo start\n'
                      '          run: python base/.github/neutrality_scan.py "$SCAN_ROOT"\n'),
         False),
        ("real scan in another step's block scalar",
         good + '      - name: Scan\n        run: |\n'
                '          python base/.github/neutrality_scan.py pr\n', False),
        ("scan run without its scan root",
         good.replace(' \"$SCAN_ROOT\"\n', "\n"), False),
        ("two scan steps",
         good + '      - name: Scan again\n        run: python base/.github/neutrality_scan.py "$SCAN_ROOT"\n',
         False),
    ):
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "neutrality.yml"
            wf.write_text(text, encoding="utf-8")
            problems = _check_workflow_reveal_pin(wf)
        if bool(problems) == should_pass:
            errors.append(
                f"workflow-pin checker test failed ({name}): "
                f"expected {'pass' if should_pass else 'fail'}, got {problems!r}"
            )

    # Links are never followed: a link to a file outside the root, a linked
    # directory, and a real directory reached through a linked parent are all
    # skipped, and the outside file's text never reaches the output. Checked
    # both on a plain tree and as tracked files in a git checkout (the path a
    # CI run takes).
    if hasattr(os, "symlink"):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = base / "outside"
            outside.mkdir()
            (outside / "secret.md").write_text(f"{secret_term}\n", encoding="utf-8")
            troot = base / "root"
            troot.mkdir()
            (troot / "clean.md").write_text("clean\n", encoding="utf-8")
            os.symlink(outside / "secret.md", troot / "link.md")
            os.symlink(outside, troot / "linked-dir")
            (outside / "sub").mkdir()
            (outside / "sub" / "deep.md").write_text(f"{secret_term}\n", encoding="utf-8")
            if _read_regular_file(troot, troot / "link.md") is not None:
                errors.append("symlink test failed: a link to a file outside the root was read")
            if _read_regular_file(troot, troot / "linked-dir" / "secret.md") is not None:
                errors.append("symlink test failed: a file under a linked directory was read")
            if _read_regular_file(troot, troot / "linked-dir" / "sub" / "deep.md") is not None:
                errors.append("symlink test failed: a file under a linked parent was read")
            found = scan(troot, pattern3, (), reveal=True)
            if found:
                errors.append(f"symlink test failed: the plain-tree scan read through a link: {found!r}")
            if subprocess.run(["git", "--version"], capture_output=True).returncode == 0:
                git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
                subprocess.run(git + ["init", "-q"], check=True)
                subprocess.run(git + ["add", "-A"], check=True)
                subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
                tracked = subprocess.run(git + ["ls-files"], capture_output=True, text=True).stdout
                if "link.md" not in tracked:
                    errors.append("symlink test setup failed: the link is not a tracked file")
                found = scan(troot, pattern3, (), reveal=True)
                if found:
                    errors.append(f"symlink test failed: the git-tracked scan read through a link: {found!r}")
            (troot / "inner").mkdir()
            (troot / "inner" / "real.md").write_text("inside\n", encoding="utf-8")
            os.symlink(troot / "inner", troot / "inner-link")
            if _read_regular_file(troot, troot / "inner-link" / "real.md") is not None:
                errors.append("symlink test failed: a path through a linked directory inside the root was read")
            if _read_regular_file(troot, troot / "inner" / "real.md") != "inside\n":
                errors.append("symlink test failed: the same file by its real path was not read")
            if _read_regular_file(troot, troot / "clean.md") != "clean\n":
                errors.append("symlink test failed: a regular file inside the root was not read")

    # Every tracked name is scanned, however unusual: a non-ASCII character, a
    # newline or a quote in a name must not make the file invisible.
    if subprocess.run(["git", "--version"], capture_output=True).returncode == 0:
        with tempfile.TemporaryDirectory() as td:
            troot = Path(td)
            odd = ["caf\u00e9.md", "a\nb.md", 'q"x.md']
            for name in odd:
                try:
                    (troot / name).write_text(f"{secret_term}\n", encoding="utf-8")
                except OSError:
                    odd.remove(name)
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
            subprocess.run(git + ["init", "-q"], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
            found = scan(troot, pattern3, (), reveal=True)
            flagged = {o.rsplit(":", 2)[0] for o in found}
            missing = [n for n in odd if n not in flagged]
            if missing:
                errors.append(f"tracked-name test failed: files with these names were not scanned: {missing!r}")

    if errors:
        print("NEUTRALITY SELF-TEST FAILURES:")
        for e in errors:
            print(f"  {e}")
        raise SystemExit(1)

    print("neutrality self-test: OK (span-based allow-phrase exemption; no links followed; every tracked name scanned; redacted by default; CI output constant with NEUTRALITY_REVEAL unset or \"false\" and on an Actions runner; workflow pins \"false\" on the scan step)")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    if argv and argv[0] == "--self-test":
        _run_self_tests()
        return 0

    root = Path(argv[0]) if argv else Path(".")
    pattern, allow = _load_config()
    offenders = scan(root, pattern, allow)
    if offenders:
        if not _reveal_matches():
            # Every CI run: verdict only. The location count is the same oracle
            # at lower resolution, so it is withheld too.
            print(CI_VERDICT)
            return 1
        # "location(s)", not "hit(s)": a redacted entry collapses every hit on a
        # line into one entry carrying its own count, so entry count == hit
        # count only on a revealing run.
        print(
            f"NEUTRALITY VIOLATION: reserved vocabulary present "
            f"({len(offenders)} location(s)):"
        )
        for o in offenders:
            print(f"  {o}")
        print("\nThis public repo must carry none of the reserved vocabulary. "
              "Remove the flagged content.")
        return 1
    print("OK: no reserved vocabulary found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
