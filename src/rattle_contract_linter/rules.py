"""Rule definitions for the Rattle Contract Linter (SpecGuard).

Each rule encodes a documented way a Rattle/AnTT contract can read stronger
than it means, or a build setting that silently drops verification. The
primary source is upstream's own catalogue in
``rattle/docs/THREAT_MODEL_DETAILS.md`` ("Contracts that mislead") at commit
3237c149 of anthropics/rattle.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str  # error | warning | info
    summary: str
    explanation: str


RULES = [
    Rule(
        "RCL001", "pattern-binder-matches-anything", "error",
        "Constant/literal in a clause pattern binds a variable and matches anything",
        "In a Rattle clause or AnTT spec pattern, `Some LIMIT`, `Some 1u8`, "
        "`Some -1`, `Some 'a'` and `Some Color::Red` do not test for that "
        "value: the name/literal binds a fresh variable, so the pattern "
        "matches any `Some`. The contract reads as a check and proves "
        "nothing. Write `result ≡ Some types.LIMIT` for a constant.",
    ),
    Rule(
        "RCL002", "vacuous-ensures", "warning",
        "ensures clause is trivially true (true / ⊤ / tt / result ≡ result)",
        "A postcondition that is always true gives callers no guarantee, "
        "however strong the proof behind it. State what the function "
        "actually establishes about `result` or the mutated state.",
    ),
    Rule(
        "RCL003", "ensures-only-about-old-state", "info",
        "ensures mentions only .old state, never result or .new state",
        "A postcondition that only talks about pre-state (.old) cannot "
        "constrain what the function returns or leaves behind. Check "
        "whether a `.new` or `result` was meant.",
    ),
    Rule(
        "RCL004", "unsatisfiable-requires", "warning",
        "requires clause looks unsatisfiable (false / ⊥ / x < x / impossible literal comparison)",
        "A precondition no caller can meet makes the contract empty: the "
        "function may do anything, because it can never be called under "
        "its contract. Sometimes intentional for unreachable code; "
        "otherwise it hides a missing guarantee.",
    ),
    Rule(
        "RCL005", "proved-false", "error",
        "proved = False disables proof checking for this target",
        "A build with `proved = False` guarantees nothing; upstream notes "
        "even safe code in it can corrupt memory. Fine for tests, "
        "dangerous if it reaches a shipped binary.",
    ),
    Rule(
        "RCL006", "unproved-modules", "warning",
        "unproved = [...] leaves listed modules without proofs",
        "Modules listed as unproved build without their contracts being "
        "checked. Anything that relies on their contracts inherits the "
        "gap.",
    ),
    Rule(
        "RCL007", "axioms-enabled", "warning",
        "axioms = [...] lets proofs assume listed axioms",
        "The verdict holds only if every listed axiom does; one false "
        "axiom proves any contract. Review each axiom's statement as "
        "written in the verdict, not as it reads in source.",
    ),
    Rule(
        "RCL008", "unconfined-function", "warning",
        "#[unconfined] function is assumed able to exit / do IO",
        "An unconfined function is not held to the usual confinement: "
        "callers cannot assume it stays within its contract's effects. "
        "Check every caller's contract accounts for that.",
    ),
    Rule(
        "RCL009", "ffi-extern-block", "warning",
        "extern block: foreign contracts become axioms in the verdict",
        "Each foreign function's contract is assumed, not proved; one "
        "false axiom voids every guarantee including memory safety. A "
        "safe import with no clause is still assumed safe at any "
        "arguments and never to exit.",
    ),
    Rule(
        "RCL010", "new-in-requires", "warning",
        "Reference .new in a requires/invariant clause can make the contract empty",
        "Upstream documents that a reference's `.new` in a precondition "
        "or invariant can make a contract empty, and the compiler's own "
        "text check misses several forms. Restate the precondition over "
        ".old/.now values.",
    ),
    Rule(
        "RCL011", "equality-blind-to-cells", "warning",
        "Clause equality (≡) cannot see inside Cell/Mutex/atomic-like types",
        "A clause sees nothing inside a Cell, RefCell, Mutex, RwLock, "
        "OnceCell, atomic or Weak (except a lock's level), so equality "
        "over such values can hold while contents differ. State the "
        "contents explicitly instead of relying on ≡.",
    ),
    Rule(
        "RCL012", "partial-spec-replaces-marks", "warning",
        "spec { λ run. partial ... requires run ensures } replaces crate total/never_panics marks",
        "A spec ending in `requires run ensures` replaces the crate's "
        "#![total] or #![never_panics] with no #[partial] on the "
        "function; on main it can drop totality so the program may panic "
        "or run forever. Confirm the weaker mark is intended.",
    ),
    Rule(
        "RCL013", "allows-entry-for-main", "warning",
        "specs/Allows.antt entry names main, which it does not limit",
        "An Allows entry does not limit `main` (or async functions) even "
        "if it names one. Give main a `limited_to` clause instead; the "
        "entry as written gives a false sense of restriction.",
    ),
    Rule(
        "RCL014", "control-characters", "warning",
        "Control characters in source or path can forge/hide verdict lines",
        "Upstream warns control characters in a library path can forge "
        "or hide lines in the printed axiom list, and crafted text can "
        "look unlike how it parses. Remove control characters from "
        "source, names and paths.",
    ),
    Rule(
        "RCL016", "closure-spec-in-macro", "warning",
        "Closure spec/always/canceled clause inside a macro invocation may be silently dropped",
        "Upstream's macro guard counts spec/always/canceled as contract "
        "clauses only in a fn header; a closure `|x| spec { ... } { ... }` "
        "has no fn token, so a macro that discards its argument can drop "
        "the caller's closure contract with no trace in the expansion "
        "(audit candidate, untested upstream). Pass the closure outside "
        "the macro, or verify the macro splices its argument verbatim.",
    ),
    Rule(
        "RCL015", "tab-before-antt-comment", "warning",
        "Tab (or no-break space) before -- starts no AnTT comment",
        "In AnTT, a `--` after a tab or no-break space is not a comment: "
        "text that looks commented out is code, and can hide what "
        "follows, even `main`. Use spaces before `--`.",
    ),
]

RULES.sort(key=lambda r: r.id)
RULES_BY_ID = {r.id: r for r in RULES}
