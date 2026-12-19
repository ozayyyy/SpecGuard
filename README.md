# SpecGuard: Rattle Contract Linter for Misleading & Vacuous Contracts in Anthropic Rattle / AnTT

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://github.com/ozayyyy/SpecGuard/actions/workflows/tests.yml/badge.svg)](https://github.com/ozayyyy/SpecGuard/actions/workflows/tests.yml)
[![Anthropic Rattle](https://img.shields.io/badge/Anthropic-Rattle%20%2F%20AnTT-orange.svg)](https://github.com/anthropics/rattle)
[![Rules](https://img.shields.io/badge/lint_rules-16-purple.svg)](docs/RULES.md)
[![SARIF](https://img.shields.io/badge/output-SARIF%20%7C%20JSON%20%7C%20text-teal.svg)](#usage)

**SpecGuard** is a static analysis linter and spec
checker for [Anthropic's Rattle](https://github.com/anthropics/rattle)
programming language and the AnTT proof assistant. Rattle gives end-to-end
formal verification of AI-written code, but a proof only proves the contract
you wrote. A misleading or vacuous specification (`ensures { result ≡ Some
LIMIT }`, where `LIMIT` silently binds a variable and matches anything)
passes verification while guaranteeing nothing. SpecGuard catches those
contract bugs, plus build settings that silently drop verification
(`proved = False`, unproved modules, assumed axioms, FFI trust boundaries),
before they reach a verdict.

No compiler build required: pure Python 3 standard library, text-level
analysis of `.rt`, `.antt`, and `BUILD.bazel` files, with text/JSON/SARIF
output for CI and code-scanning.

## Quickstart: lint Rattle contracts in 30 seconds

```bash
pip install git+https://github.com/ozayyyy/SpecGuard
rattle-contract-linter path/to/your/rattle/project
```

Real output on the bundled synthetic demo (`examples/misleading.rt`):

```text
$ rattle-contract-linter examples/misleading.rt
examples/misleading.rt:3:22: error: RCL001 pattern-binder-matches-anything: pattern `Some LIMIT` binds a variable and matches anything; qualify constants (e.g. types.NAME) to test a value
    ensures { result ≡ Some LIMIT }
examples/misleading.rt:9:16: warning: RCL010 new-in-requires: `.new` in a precondition/invariant can make the contract empty
    requires { x.new ≡ 1 }
examples/misleading.rt:10:5: warning: RCL002 vacuous-ensures: vacuous ensures { true }: postcondition is always true
    ensures { true }
3 finding(s): 1 error, 2 warning, 0 info
```

Exit code is 1 when an error-severity finding is present (configurable with
`--fail-on error|warning|never`), so it drops straight into CI.

## Why does a verified language need a contract linter?

Rattle's threat model defends against a wrong *proof*: the adversary is the
author of `proofs/`, who may be lazy, careless, or an AI agent looking for a
shortcut. It explicitly does **not** defend against a wrong *specification*.
Upstream documents dozens of ways a contract reads stronger than it means:
pattern binders that match anything, equality that cannot see inside a
`Cell`, preconditions no caller can meet, partial specs that silently replace
`#![total]`, and ships no checker for them. SpecGuard encodes that catalogue
as 16 high-precision lint rules (RCL001 to RCL016), each fixture-tested with
bad/good pairs. See [docs/RULES.md](docs/RULES.md) for every rule with
examples.

Validated against upstream at commit `3237c149`: scanning `rattle/examples`
produces 5 findings, all genuine (one `proved = False` test target, four
`#[unconfined]` functions), zero false positives. Scanning `rattle/library`
surfaces its real trust surface: 22 `proved = False` test targets, 3
unproved-module lists, the allocator's `extern` block, and 1,176
`#[unconfined]` functions in std internals.

## Rules

| ID | Severity | Catches |
|---|---|---|
| RCL001 | error | Pattern binder matches anything (`Some LIMIT`, `Some 1u8`, `Some 'a'`) |
| RCL002 | warning | Vacuous `ensures` (`true` / `⊤` / `result ≡ result`) |
| RCL003 | info | `ensures` only about `.old` state |
| RCL004 | warning | Unsatisfiable `requires` (`⊥`, `x < x`), empty contract |
| RCL005 | error | `proved = False` in BUILD.bazel |
| RCL006 | warning | `unproved = [...]` modules |
| RCL007 | warning | `axioms = [...]` assumed by proofs |
| RCL008 | warning | `#[unconfined]` functions |
| RCL009 | warning | `extern` FFI blocks (contracts become axioms) |
| RCL010 | warning | `.new` in `requires`/invariant (can empty the contract) |
| RCL011 | warning | Clause equality blind to Cell/Mutex/atomic contents |
| RCL012 | warning | Partial `spec` replacing total/never_panics marks |
| RCL013 | warning | `specs/Allows.antt` entry naming `main` (does not limit it) |
| RCL014 | warning | Control/bidi characters that can forge verdict output |
| RCL015 | warning | Tab before `--` in AnTT (not a comment, text is code) |
| RCL016 | warning | Closure `spec` clause inside a macro invocation (may be dropped) |

Full explanations and bad/good examples: [docs/RULES.md](docs/RULES.md).

## Usage

```bash
rattle-contract-linter [paths...]              # scan files/dirs (default: .)
rattle-contract-linter --format json src/      # machine-readable findings
rattle-contract-linter --format sarif src/     # GitHub code-scanning SARIF
rattle-contract-linter --fail-on warning src/  # CI gate on warnings too
rattle-contract-linter --rules RCL001,RCL005 src/
rattle-contract-linter --exclude '*/tests/*' src/
rattle-contract-linter --list-rules
specguard src/                                  # alias entry point
```

Suppress a finding inline (same line or the line above), or a whole file:

```rust
ensures { result ≡ Some LIMIT }  // rattle-contract-linter: ignore RCL001
// specguard: ignore-file
```

## FAQ

### How do I check that a Rattle contract actually means what it says?

Run SpecGuard over the crate, then read every flagged clause against
[docs/RULES.md](docs/RULES.md). For a program-level guarantee, upstream also
recommends restating the claim yourself in AnTT and proving it equals
`main-guarantee` by `refl`. No linter replaces that.

### Does SpecGuard verify Rattle proofs or replace the Rattle compiler?

No. It is a text-level linter, not the compiler and not a proof checker. It
cannot resolve names, types, or macros the way the frontend does, so it is
deliberately conservative: precision over recall, and heuristic rules
(RCL003, RCL011) are labelled info/warning. A clean SpecGuard run means "no
known misleading-contract pattern found", never "verified".

### Which Rattle / AnTT version does this target?

Pinned to anthropics/rattle commit `3237c149` (2026-12-17, the initial
research-preview release). Upstream states Rattle is not maintained and not
accepting contributions, so rule semantics may drift if a fork revives it.

### How do I use this in CI or GitHub code scanning?

`rattle-contract-linter --format sarif --fail-on warning .` emits SARIF
2.1.0; upload it with your code-scanning action, or gate the job on the exit
code with the default text format.

### Is this an official Anthropic tool?

No. Independent community tool, not affiliated with or endorsed by
Anthropic. Rattle and AnTT are Anthropic's open-source research preview
(Apache-2.0).

## Limitations

- Text-level analysis only: no name/type resolution, no macro expansion.
  RCL016 covers macro *invocations*; `macro_rules!` definitions that discard
  closure arguments need manual review (see the advisory in docs/RULES.md).
- RCL011 is heuristic: it fires when a Cell/Mutex/atomic type appears in a
  function signature whose clause uses `≡`; some hits are benign.
- `#[unconfined]` (RCL008) is common inside std internals; use `--rules` or
  `--exclude` to scope it to your own crates.

## Related Rattle and AnTT tools

- [Rattle-Attest](https://github.com/ozayyyy/Rattle-Attest): audit the verdict axioms and trust base of a verified Rattle program in CI.
- [AnTT Lemma Search](https://github.com/ozayyyy/AnTT-lemma-search): search AnTT and Mathlib theorems by name and type.

## Development

```bash
python3 -m unittest discover -s tests   # 33 tests, bad/good fixture per rule
```

Apache-2.0. See [NOTICE](NOTICE).
