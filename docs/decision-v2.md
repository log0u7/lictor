# augure/decision@2: the build recipe Lictor consumes

Status: proposed, implemented incrementally on `clean/2026-12`.

`augure/decision@1` is the audit payload Augure emits: `applicable`,
`ranking`, `selected`, `plan`, `explain`, and - when the consumer passes
`buildable:` - `buildability`, `class_ranking` and `build_constraints` (the legacy hash, no longer consumed by Lictor).
Augure DECIDES; it never builds.

`decision@2` is the half Lictor consumes to BUILD and DELIVER a payload
itself - no hand-written per-target exploit, no ronin in the loop. It is
not a new schema Augure stamps; it is the contract between the decision
and the builder/executor, this document being the Lictor-side half of
`CONTRACT-constraints.md`.

## 1. The build recipe

For the selected technique Lictor needs, from facts only:

- **a layout** - the slot sequence that becomes bytes. Built-in layouts
  live in `lib/config/build_layouts.yml`; a pack's `build:` section
  overrides per technique. Slots: `padding`/`measured_offset`,
  `qword`/`dword`/`word`, `chain`, `shellcode`, `fmtstr_leak`. Address
  references resolve from facts: `win`, `gadget:TYPE[+N]`,
  `plt_addr:NAME`, `got_addr:NAME`, `leak:NAME`, `sym:NAME[+N]`,
  `const:N`.
- **the measured offset** - read off the static frame first
  (`AugureProfiler::StaticOffset`), the gdb cyclic pattern as the
  fallback/verifier. Never a per-target constant.
- **the return address / chain words** - resolved from the facts, each
  with its provenance (`win_symbol:win@0x…`, `gadget:…@0x…`).
- **the constraints** - what the facts impose on ANY payload, in the
  shared vocabulary (§2 below). Lictor APPLIES them; the SMT proof is
  Augure's.

`PayloadBuilder.build` returns `{path, offset, offset_source, sink, ret,
ret_source, variant, arch, size}` - the recipe realized as bytes plus
its provenance.

## 2. The constraint vocabulary (reused verbatim)

Lictor reuses `CONTRACT-constraints.md` §2 **verbatim** - it does NOT
define a parallel language:

    nul_free, badchars, alignment, width_fit, offset_arith, length_fit

A constraint is a Hash keyed by `kind` (the §2 fields). `Lictor::ConstraintCheck`
re-runs the SAME checks on the CONCRETE payload the builder assembled and
keeps the contract's honesty labels:

- **proven** - a solver returned sat/unsat. Augure only. The builder has
  no solver, so it NEVER emits `proven`.
- **refuted** - unsat (a solver said the precondition cannot hold).
- **arithmetic-only** - no solver; the fast path decided it (true/false).
- **unknown** - a value stayed symbolic and no solver decided it;
  `feasible` is `nil`, never a silent pass.

`feasible == true` means the precondition HOLDS (the §2 polarity). The
builder refuses with `constraint_violated` when any check is
`feasible == false`; `unknown` checks are surfaced in the result, not
silently passed. Because the builder pins every symbolic field from its
own concrete slot words, its re-check is decisive (arithmetic-only),
not unknown.

Augure's decision surface: the contract (§6) puts a per-candidate
`constraints: [ … ]` list of §2 objects in `decision[:candidates]`. That
list is the ONLY constraint input Lictor consumes
(`ConstraintCheck.from_decision`); the legacy `build_constraints` hash
translation has been removed and a decision carrying only that hash
imposes nothing.

## 3. The builder-delivered executor

`--executor builder` (`Lictor::BuilderExecutor`) closes the loop without
ronin:

1. build the payload from the recipe;
2. apply the constraints (§2) on the concrete bytes - refuse
   `constraint_violated` before the wire;
3. open ONE Tube/Stage to the target;
4. if the strike references `leak:NAME` facts not yet known, run a leak
   stage on the SAME connection (§4);
5. deliver the strike; read the flag (`flag_regex`).

The manual handoff stays the default; the builder executor is explicit.

## 4. Single-connection multi-stage

Harvest re-parses across SEPARATE connections - a fresh ASLR each time, so
a leak gathered there is already stale. `Lictor::Stage` keeps ONE socket
open across the leak and the strike (one ASLR). The base/offset arithmetic
(`Lictor::AddressSpace`) is fact-driven:

    base   = leaked(anchor) - sym_addr(anchor)      # runtime - static
    target = base + sym_addr(target)                # same module

The anchor is a leaked symbol the facts also give a `sym_addr` static
offset for; each needed `leak:NAME` is computed `base + sym_addr(NAME)`
and enriched into the facts as an observed-live `leaked_address`. No
per-target constant: one number is the service's (runtime), one is the
binary's (static, profiled).

## 5. Typed-failure round-trip

A build/delivery that does not reach the flag emits a TYPED reason
(`Lictor::Observation::REASONS`):

    success | constraint_violated | base_unresolved | missing_primitive | no_flag

Two round-trip paths:

1. **The outcome fact (today, no schema change).** An executed attempt
   trails `outcome(technique, success:bool)`, which `Priors.from_trail`
   folds into the bandit posterior. A builder attempt that refused or
   missed with a typed reason is also trailed as an outcome
   (`success:false`, `reason:`), so a technique that cannot build/deliver
   here is downgraded by the loop - learning, not a hand-tuned prior. A
   pure handoff (no reason, nothing attempted) stays unrecorded.
2. **The observed-fact atom (proposed).** A reason that is a property of
   the TARGET (not of one attempt) should become an Augure fact so the
   DECISION changes. Augure's fact schema (`Facts::SCHEMA`) is closed and
   owned by Augure; the proposed atom is

        observed_outcome("<technique>", "<reason>").

   Lictor does NOT inject an unknown predicate into a fact base (the
   strict parser rejects it - the contract working). `Observation.proposed_atom`
   produces the atom for when the predicate lands in the schema.

### Gaps / reconciliation TODOs

- **Augure emits the §2 `constraints:` list** per candidate and Lictor
  reads it from `decision[:candidates]`; the legacy `build_constraints`
  translation path is retired.
- **`observed_outcome` is not yet in `Facts::SCHEMA`.** Path 2 above
  stays trail-only (path 1) until the predicate is added Augure-side.
- **libc base arithmetic** needs the leaked libc symbol's offset. Today
  that offset is fact-driven only for in-module (PIE) anchoring via
  `sym_addr`; a libc-offset fact predicate (keyed by `glibc_minor`)
  would make a ret2libc strike fully fact-driven. Until then the libc
  symbol offsets ride as operator `--param`s.
- **Solver-backed `proven` in Lictor** is deliberately absent: Lictor
  stays `arithmetic-only`. If a builder-side solver is ever wanted, it
  reuses Augure's `SmtProcess`, never a reimplementation.
