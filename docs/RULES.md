# Rattle Contract Linter rules (SpecGuard)

Every rule encodes a documented way a Rattle/AnTT contract can read stronger
than it means, or a build setting that silently drops verification. Primary
source: upstream `rattle/docs/THREAT_MODEL_DETAILS.md` ("Contracts that
mislead") at anthropics/rattle commit `3237c149`, plus RCL016, identified by static analysis of the macro guard
(closure spec clauses; not yet confirmed against a built toolchain).
Suppress with `// rattle-contract-linter: ignore RCL001` on the line or the
line above, or `ignore-file` anywhere in the file.

## RCL001 pattern-binder-matches-anything (error)

**Constant/literal in a clause pattern binds a variable and matches anything**

In a Rattle clause or AnTT spec pattern, `Some LIMIT`, `Some 1u8`, `Some -1`, `Some 'a'` and `Some Color::Red` do not test for that value: the name/literal binds a fresh variable, so the pattern matches any `Some`. The contract reads as a check and proves nothing. Write `result ≡ Some types.LIMIT` for a constant.

Bad:

```
ensures { result ≡ Some LIMIT }
```

Good:

```
ensures { result ≡ Some types.LIMIT }
```

## RCL002 vacuous-ensures (warning)

**ensures clause is trivially true (true / ⊤ / tt / result ≡ result)**

A postcondition that is always true gives callers no guarantee, however strong the proof behind it. State what the function actually establishes about `result` or the mutated state.

Bad:

```
ensures { true }
```

Good:

```
ensures { result ≡ types.LIMIT }
```

## RCL003 ensures-only-about-old-state (info)

**ensures mentions only .old state, never result or .new state**

A postcondition that only talks about pre-state (.old) cannot constrain what the function returns or leaves behind. Check whether a `.new` or `result` was meant.

Bad:

```
ensures { x.old ≡ 1 }
```

Good:

```
ensures { x.new ≡ x.old + 1 }
```

## RCL004 unsatisfiable-requires (warning)

**requires clause looks unsatisfiable (false / ⊥ / x < x / impossible literal comparison)**

A precondition no caller can meet makes the contract empty: the function may do anything, because it can never be called under its contract. Sometimes intentional for unreachable code; otherwise it hides a missing guarantee.

Bad:

```
requires { ⊥ }
```

Good:

```
requires { 0 < size }
```

## RCL005 proved-false (error)

**proved = False disables proof checking for this target**

A build with `proved = False` guarantees nothing; upstream notes even safe code in it can corrupt memory. Fine for tests, dangerous if it reaches a shipped binary.

Bad:

```
rattle_library(name = "x", proved = False)
```

Good:

```
rattle_library(name = "x")
```

## RCL006 unproved-modules (warning)

**unproved = [...] leaves listed modules without proofs**

Modules listed as unproved build without their contracts being checked. Anything that relies on their contracts inherits the gap.

Bad:

```
unproved = ["vec-unproved"]
```

Good:

```
(no unproved list; modules proved)
```

## RCL007 axioms-enabled (warning)

**axioms = [...] lets proofs assume listed axioms**

The verdict holds only if every listed axiom does; one false axiom proves any contract. Review each axiom's statement as written in the verdict, not as it reads in source.

Bad:

```
axioms = ["antt"]
```

Good:

```
(no axioms listed)
```

## RCL008 unconfined-function (warning)

**#[unconfined] function is assumed able to exit / do IO**

An unconfined function is not held to the usual confinement: callers cannot assume it stays within its contract's effects. Check every caller's contract accounts for that.

Bad:

```
#[unconfined] fn main() { }
```

Good:

```
#[total] fn f() { }
```

## RCL009 ffi-extern-block (warning)

**extern block: foreign contracts become axioms in the verdict**

Each foreign function's contract is assumed, not proved; one false axiom voids every guarantee including memory safety. A safe import with no clause is still assumed safe at any arguments and never to exit.

Bad:

```
unsafe extern "C" { fn puts(); }
```

Good:

```
(foreign code behind a proved wrapper)
```

## RCL010 new-in-requires (warning)

**Reference .new in a requires/invariant clause can make the contract empty**

Upstream documents that a reference's `.new` in a precondition or invariant can make a contract empty, and the compiler's own text check misses several forms. Restate the precondition over .old/.now values.

Bad:

```
requires { x.new ≡ 1 }
```

Good:

```
requires { x.old ≡ 1 }
```

## RCL011 equality-blind-to-cells (warning)

**Clause equality (≡) cannot see inside Cell/Mutex/atomic-like types**

A clause sees nothing inside a Cell, RefCell, Mutex, RwLock, OnceCell, atomic or Weak (except a lock's level), so equality over such values can hold while contents differ. State the contents explicitly instead of relying on ≡.

Bad:

```
fn f(a: &Cell<u8>) ensures { result ≡ a }
```

Good:

```
ensures { result ≡ a.now }  -- state contents explicitly
```

## RCL012 partial-spec-replaces-marks (warning)

**spec { λ run. partial ... requires run ensures } replaces crate total/never_panics marks**

A spec ending in `requires run ensures` replaces the crate's #![total] or #![never_panics] with no #[partial] on the function; on main it can drop totality so the program may panic or run forever. Confirm the weaker mark is intended.

Bad:

```
spec { λ run. partial (...) requires run ensures }
```

Good:

```
spec { λ run. total (...) requires run ensures }
```

## RCL013 allows-entry-for-main (warning)

**specs/Allows.antt entry names main, which it does not limit**

An Allows entry does not limit `main` (or async functions) even if it names one. Give main a `limited_to` clause instead; the entry as written gives a false sense of restriction.

Bad:

```
("main", unrestricted)  -- in specs/Allows.antt
```

Good:

```
limited_to clause on main itself
```

## RCL014 control-characters (warning)

**Control characters in source or path can forge/hide verdict lines**

Upstream warns control characters in a library path can forge or hide lines in the printed axiom list, and crafted text can look unlike how it parses. Remove control characters from source, names and paths.

Bad:

```
U+202E RIGHT-TO-LEFT OVERRIDE in a string/path
```

Good:

```
plain ASCII names and paths
```

## RCL015 tab-before-antt-comment (warning)

**Tab (or no-break space) before -- starts no AnTT comment**

In AnTT, a `--` after a tab or no-break space is not a comment: text that looks commented out is code, and can hide what follows, even `main`. Use spaces before `--`.

Bad:

```
x = 1<TAB>-- looks like a comment, is code
```

Good:

```
x = 1  -- a comment
```

## RCL016 closure-spec-in-macro (warning)

**Closure spec/always/canceled clause inside a macro invocation may be silently dropped**

Upstream's macro guard counts spec/always/canceled as contract clauses only in a fn header; a closure `|x| spec { ... } { ... }` has no fn token, so a macro that discards its argument can drop the caller's closure contract with no trace in the expansion (identified by static analysis; not yet confirmed against a built toolchain). Pass the closure outside the macro, or verify the macro splices its argument verbatim.

Bad:

```
spawn!(move |x| spec { ... } { x })
```

Good:

```
promise.spawn(move |x| spec { ... } { x })
```

## Known-pattern advisory: macro_rules bodies

RCL016 flags closure `spec`/`always`/`canceled` clauses inside macro
*invocations*. It does not analyse `macro_rules!` definitions: a macro that
accepts a closure argument and discards it (or splices it where the contract
clause is not in a fn header) can drop the caller's contract the same way.
Review macro definitions that take closure/expression arguments by hand, and
prefer passing contract-bearing closures outside macro invocations.
