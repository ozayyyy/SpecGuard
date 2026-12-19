"""Core linting engine: text-level, stdlib only, precision over recall."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field

from .rules import RULES_BY_ID

SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}

SCAN_SUFFIXES = (".rt", ".antt", ".bzl")
SCAN_BASENAMES = {"BUILD", "BUILD.bazel"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    column: int
    message: str
    snippet: str = ""

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "rule_name": RULES_BY_ID[self.rule_id].name,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
        }


@dataclass
class Clause:
    kind: str          # requires / ensures / spec / invariant / ...
    start: int         # offset of clause keyword
    body_start: int    # offset just after '{'
    body_end: int      # offset of matching '}'
    body: str = field(default="")
    name: str = ""


# ---------------------------------------------------------------- masking

def _mask(text: str, antt: bool) -> str:
    """Blank out comments and string/char literals, preserving offsets.

    Rattle (.rt) uses // comments; AnTT (.antt) uses -- comments (only when
    not preceded by a tab/no-break space, per upstream docs -- we mask the
    common case and let RCL015 flag the tricky one on the raw text).
    """
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if not antt and c == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif antt and c == "-" and nxt == "-" and (i == 0 or text[i - 1] not in "\t\u00a0"):
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 1
                j += 1
            j = min(j + 1, n)
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


CLAUSE_RE = re.compile(
    r"(?<![\w.\-])(requires\*?|ensures\*?|invariant|total_if|panics_only_if|spec|always\s+io|"
    r"requires\s+io|ensures\s+io|ghost)\b[^{;]*\{"
)


def extract_clauses(masked: str) -> list[Clause]:
    clauses = []
    for m in CLAUSE_RE.finditer(masked):
        brace = m.end() - 1
        depth = 0
        j = brace
        while j < len(masked):
            if masked[j] == "{":
                depth += 1
            elif masked[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= len(masked):
            continue
        kind = re.sub(r"\s+", " ", m.group(1)).replace("*", "")
        between = masked[m.end(1):brace].strip()
        name = between if re.fullmatch(r"[\w\-]+", between) else ""
        clauses.append(Clause(kind, m.start(), brace + 1, j, masked[brace + 1:j], name))
    return clauses


# ---------------------------------------------------------------- helpers

def _line_col(text: str, offset: int):
    line = text.count("\n", 0, offset) + 1
    col = offset - (text.rfind("\n", 0, offset))
    return line, col


SUPPRESS_RE = re.compile(
    r"(?:rattle-contract-linter|specguard)\s*:\s*ignore(?:-file)?\b([^\n]*)", re.I
)


def _suppressions(raw_lines):
    """Return (file_ignored_ids, {line_no: set(ids)}); empty set = all rules."""
    file_ids = None
    per_line = {}
    for idx, line in enumerate(raw_lines, start=1):
        m = SUPPRESS_RE.search(line)
        if not m:
            continue
        ids = set(re.findall(r"RCL\d{3}", m.group(1).upper()))
        if "ignore-file" in line.lower():
            file_ids = ids
        else:
            # applies to this line and the next (comment-above style)
            per_line.setdefault(idx, set()).update(ids)
            per_line.setdefault(idx + 1, set()).update(ids)
            if not ids:
                per_line[idx] = set()
                per_line[idx + 1] = set()
    return file_ids, per_line


def _is_suppressed(finding, file_ids, per_line):
    if file_ids is not None and (not file_ids or finding.rule_id in file_ids):
        return True
    if finding.line in per_line:
        ids = per_line[finding.line]
        if not ids or finding.rule_id in ids:
            return True
    return False


# ---------------------------------------------------------------- rules

# Pattern position: after ≡ / = / ↦ / | arm / let ... =, constructor applied
# to a binder-that-looks-like-a-constant.
_PATTERN_CTX = r"(?:≡|↦|\||\blet\b[^=]*=|\bmatch\b[^=]*=)\s*\(?\s*"
_BINDER = (
    r"(?:(?P<const>[A-Z][A-Z0-9_]{1,})\b"          # LIMIT, MAX_SIZE (not None/tt)
    r"|(?P<suffixed>\d+(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|f32|f64))\b"
    r"|(?P<signed>-\d+)\b"
    r"|(?P<char>'(?:\\.|[^'])')"
    r"|(?P<path>[A-Z]\w*::[A-Z]\w*))"
)
PATTERN_BINDER_RE = re.compile(
    _PATTERN_CTX + r"(?:Some|Ok|Err)\s+" + _BINDER
)
LET_BINDER_RE = re.compile(
    r"\blet\s*\(?\s*(?:[A-Z]\w*::[A-Z]\w*|\d+(?:u8|u16|u32|u64|usize|i8|i16|i32|i64|isize)\b|-\d+\b|'(?:\\.|[^'])')"
    r"\s*(?:,|\))"
)
_WHITELIST_CONSTS = {"None", "True", "False"}

CELL_TYPES = (
    "Cell", "RefCell", "OnceCell", "Mutex", "RwLock", "OnceLock",
    "LazyCell", "LazyLock", "TakeOnce", "Weak", "UnsafeCell",
)


def lint_text(text: str, path: str = "<input>", enabled=None) -> list[Finding]:
    enabled = set(enabled) if enabled else set(RULES_BY_ID)
    findings: list[Finding] = []
    raw_lines = text.split("\n")
    basename = os.path.basename(path)
    is_ant = path.endswith(".antt")
    is_build = basename in SCAN_BASENAMES or path.endswith(".bzl")
    masked = _mask(text, antt=is_ant)

    def add(rule_id, offset, message):
        if rule_id not in enabled:
            return
        line, col = _line_col(text, offset)
        snippet = raw_lines[line - 1].strip()[:160] if line <= len(raw_lines) else ""
        findings.append(Finding(rule_id, RULES_BY_ID[rule_id].severity,
                                path, line, col, message, snippet))

    # RCL014 control characters (raw text + path)
    for m in re.finditer(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]", text):
        add("RCL014", m.start(),
            f"control/bidi character U+{ord(m.group()):04X} in source; can forge/hide verdict output")
        break  # one per file is enough signal
    if re.search(r"[\x00-\x1f\x7f]", path):
        add("RCL014", 0, "control character in file path; can forge/hide axiom-list lines")

    # RCL015 tab / no-break space before -- in AnTT
    if is_ant:
        for m in re.finditer(r"[\t\u00a0]--", text):
            add("RCL015", m.start() + 1,
                "'--' after a tab/no-break space is not an AnTT comment; following text is code")

    # Rattle clauses live in .rt; .antt files get pattern/Allows/text rules only
    clauses = extract_clauses(masked) if not is_build and not is_ant else []

    for clause in clauses:
        body = clause.body
        base = clause.body_start
        stripped = body.strip()

        # RCL001 pattern binders inside clauses
        for m in PATTERN_BINDER_RE.finditer(body):
            if m.group("const") in _WHITELIST_CONSTS:
                continue
            add("RCL001", base + m.start(),
                f"pattern `{m.group(0).split('≡')[-1].strip()}` binds a variable and matches "
                f"anything; qualify constants (e.g. types.NAME) to test a value")
        for m in LET_BINDER_RE.finditer(body):
            add("RCL001", base + m.start(),
                "let-pattern with a literal/variant binds a variable and tests nothing")

        if clause.kind.startswith("ensures") and not clause.name:
            # RCL002 vacuous ensures
            if stripped in ("true", "⊤", "tt") or re.fullmatch(
                    r"\(?\s*([\w.\-]+)\s*≡\s*\1\s*\)?", stripped):
                add("RCL002", clause.start,
                    f"vacuous ensures {{ {stripped} }}: postcondition is always true")
            # RCL003 only .old state
            elif ".old" in body and "result" not in body and ".new" not in body \
                    and ".now" not in body:
                add("RCL003", clause.start,
                    "ensures mentions only .old state; it constrains neither result nor new state")

        if clause.kind.startswith("requires") or clause.kind == "invariant":
            # RCL004 unsatisfiable requires
            if stripped in ("false", "⊥"):
                add("RCL004", clause.start,
                    f"requires {{ {stripped} }} can never be met; contract is empty")
            else:
                m = re.search(r"(?<![\w.\-])([\w\-]+(?:\.[\w\-]+)?)\s*<\s*\1(?![\w.\-])", body)
                if m:
                    add("RCL004", base + m.start(),
                        f"requires `{m.group(0)}` is unsatisfiable; contract is empty")
                m = re.search(r"(?<![\w.%])(?<!% )(?<!%  )(\d+)\s*(<|>|≤|≥)\s*(\d+)(?![\w.%])", body)
                if m:
                    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
                    ok = {"<": a < b, ">": a > b, "≤": a <= b, "≥": a >= b}[op]
                    if not ok:
                        add("RCL004", base + m.start(),
                            f"requires `{m.group(0)}` is unsatisfiable; contract is empty")
            # RCL010 .new in requires/invariant
            for m in re.finditer(r"[\w\)]\.new\b(?![\w\-])", body):
                add("RCL010", base + m.start(),
                    "`.new` in a precondition/invariant can make the contract empty")

        # RCL011 equality blind to cells (type may be in the fn header)
        if "≡" in body:
            header_start = max(masked.rfind("}\n", 0, clause.start),
                               masked.rfind(";", 0, clause.start)) + 1
            header = masked[header_start:clause.start]
            fn_at = header.rfind("fn ")
            header = header[fn_at:] if fn_at >= 0 else ""
            header = header.split("->")[0]  # parameters only, not return type
            for t in CELL_TYPES:
                m = re.search(rf"\b{t}\b", body)
                mh = None if m else re.search(rf"\b{t}\b", header)
                if m or mh:
                    add("RCL011", base + m.start() if m else header_start + mh.start(),
                        f"clause equality cannot see inside {t}; ≡ may hold while contents differ")
                    break
            m = re.search(r"\bAtomic\w*\b", body) or re.search(r"\bAtomic\w*\b", header)
            if m:
                add("RCL011", clause.start,
                    "clause equality cannot see inside atomics; ≡ may hold while contents differ")

        # RCL012 partial spec replacing marks
        if clause.kind == "spec" and re.search(
                r"λ\s*run\.\s*partial\b.*requires\s+run\s+ensures", body, re.S):
            add("RCL012", clause.start,
                "partial spec replaces crate #![total]/#![never_panics] marks for this function")

    if not is_build:
        # RCL001 also in AnTT spec match arms outside Rattle clauses
        if is_ant:
            covered = {(f.line, f.column) for f in findings if f.rule_id == "RCL001"}
            for m in PATTERN_BINDER_RE.finditer(masked):
                if m.group("const") in _WHITELIST_CONSTS:
                    continue
                line, col = _line_col(text, m.start())
                if (line, col) in covered:
                    continue
                add("RCL001", m.start(),
                    "pattern binds a variable and matches anything; qualify constants to test a value")

        # RCL008 #[unconfined]
        for m in re.finditer(r"#\[\s*unconfined\s*\]", masked):
            add("RCL008", m.start(),
                "#[unconfined]: callers cannot assume confinement to contract effects")

        # RCL009 extern blocks
        for m in re.finditer(r"\b(?:unsafe\s+)?extern\s+\"[^\"]*\"\s*\{", text):
            # use raw text: the ABI string is masked out above
            line_start = text.rfind("\n", 0, m.start()) + 1
            if text[line_start:m.start()].strip().startswith("//"):
                continue
            add("RCL009", m.start(),
                "extern block: foreign contracts become assumed axioms in the verdict")

        # RCL013 Allows entry naming main
        if basename == "Allows.antt":
            for m in re.finditer(r'"(?:[\w:]*::)?main"\s*,', text):
                add("RCL013", m.start(),
                    "Allows entry names main, which it does not limit; use limited_to on main")

    if not is_build and not is_ant:
        # RCL016: closure spec/always/canceled inside a macro invocation.
        # The macro guard only counts these clauses in a fn header, so a
        # macro that drops its argument drops the closure contract silently.
        for m in re.finditer(r"\b(?!macro_rules\b)([A-Za-z_]\w*)!\s*([\(\[\{])", masked):
            open_ch = m.group(2)
            close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
            depth, j = 0, m.end() - 1
            while j < len(masked):
                if masked[j] == open_ch:
                    depth += 1
                elif masked[j] == close_ch:
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            region = masked[m.end():j]
            cm = re.search(r"\|[^|\n]*\|\s*(?:spec|always|canceled)\b", region)
            if cm:
                add("RCL016", m.end() + cm.start(),
                    f"closure contract inside macro invocation `{m.group(1)}!` may be "
                    "silently dropped if the macro discards its argument")

    if is_build:
        for m in re.finditer(r"\bproved\s*=\s*False\b", masked):
            add("RCL005", m.start(), "proved = False: no proof checking for this target")
        for m in re.finditer(r"\bunproved\s*=\s*\[", masked):
            add("RCL006", m.start(), "unproved modules build without checked contracts")
        for m in re.finditer(r"\baxioms\s*=\s*(\[[^\]]*\]|[A-Z_][A-Z0-9_]*)", masked, re.S):
            if m.group(1).strip() not in ("[]", "[ ]"):
                add("RCL007", m.start(),
                    "axioms enabled: verdict assumes each listed axiom; a false one proves anything")

    file_ids, per_line = _suppressions(raw_lines)
    findings = [f for f in findings if not _is_suppressed(f, file_ids, per_line)]
    seen, unique = set(), []
    for f in findings:
        key = (f.rule_id, f.path, f.line, f.column)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return unique


def iter_files(paths, excludes=()):
    for p in paths:
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
                for name in sorted(files):
                    fp = os.path.join(root, name)
                    if name in SCAN_BASENAMES or fp.endswith(SCAN_SUFFIXES):
                        if any(fnmatch.fnmatch(fp, pat) or fnmatch.fnmatch(name, pat)
                               for pat in excludes):
                            continue
                        yield fp


def lint_paths(paths, excludes=(), enabled=None) -> list[Finding]:
    findings = []
    for fp in iter_files(paths, excludes):
        try:
            with open(fp, "rb") as fh:
                raw = fh.read()
            text = raw.decode("utf-8", errors="replace")
        except OSError:
            continue
        findings.extend(lint_text(text, path=fp, enabled=enabled))
    findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return findings
