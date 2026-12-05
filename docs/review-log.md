# Review log - Lictor-side remediation audit

Date: 2026-12-05
Branch: `phase-1/decision2`
Scope: `lib/`, `bin/`, `mcp_server/lib`, `spec/`, `lab/`, `docs/`,
`examples/`, `tools/`.

This log records what was checked, how, and what was found. Findings are
stated as observed; a violation is flagged and its fix named.

## 1. No per-target exploit code remains in lib/

The contamination was hand-written per-target exploits.

Checks:

- `grep -rnE "Ronin::Exploits|class .*< *Exploit" lib bin mcp_server/lib`
  finds exactly two places. `lib/lictor/handoff.rb` builds the
  *recipe string* naming a ronin mixin (a label, no code).
  `lib/lictor/templates/scaffold_exploit.rb.erb` is the review-first
  scaffold TEMPLATE (an `.erb` draft the operator reviews; it holds
  placeholders, not an exploit for any binary).
- No file under `lib/`, `bin/` or `mcp_server/lib` requires
  `ronin/exploits/exploit` or defines an `Exploit` subclass.
  `spec/anti_contamination_spec.rb` enforces this repo-wide and stays
  green.
- `lib/config/build_layouts.yml` holds slot sequences (data): padding,
  win/gadget/leak references, chains of `gadget:`/`plt_addr:`/`sym:`
  references. No literal addresses and no binary-specific constants
  appear in `lib/` outside the generic packers (`srop_frame`, `fmt_write`).
- The builder-delivered executor derives every address from a fact or
  from base-plus-offset over a leak; a missing fact is a typed failure
  (`missing_primitive`, `base_unresolved`), never a guessed constant.

Result: confirmed. No per-target exploit code remains in `lib/`.

## 2. AGENTS.md rules 4 and 5 are honored

Rule 4 - Lictor never decides technique selection:

- The only places `technique` receives a value are
  `lib/lictor/run.rb` (`decision[:selected]`, Augure's output),
  `bin/lictor` (the operator's argument or `decision[:selected]`) and
  `mcp_server/lib/lictor-mcp/server.rb` (the caller's value, else
  `Handoff.plan(...)[:selected]`). `Handoff.plan` calls
  `Augure::Pipeline.analyze` and returns its selection; the optional
  `technique:` override pins an operator-named technique, it does not
  choose one.
- Searching `lib/` for branching on technique names (`case technique`,
  `technique ==`) finds none. The `when "..."` hits are report/trail
  event types and layout slot kinds, not technique selection.
- `BuilderExecutor` takes `technique:` as an input and builds the layout
  registered for it; layout *variants* are resolved by whether the facts
  satisfy the layout's references, which is layout resolution, not
  technique selection.
- The A1 harness (`tools/delivery_rate.rb`) follows the same discipline:
  it asks Augure for the decision, reports whether Augure agrees with the
  technique each synthetic family is delivered under, and says so when it
  does not. It never picks a technique to make a family succeed.

Rule 5 - no exploit CODE, fact-driven delivery:

- Delivery is exercised only against the synthetic services of
  `spec/support/vuln_server.rb`. Layouts are data; facts come from `nm`
  over the synthetic binaries, the same way the profiler would measure
  them.

Result: confirmed for both rules.

## 3. The legacy build_constraints path is removed

- `lib/` and `bin/` contain no reference to `build_constraints`.
  `ConstraintCheck.from_decision` reads only `decision[:candidates]`
  (the entry for the selected technique, its `constraints` list), and
  `Handoff.plan`/`Run` call only that.
- `spec/constraint_check_spec.rb` pins the behavior: a decision carrying
  only a `build_constraints` hash yields `[]`. `spec/plan_constraints_spec.rb`
  asserts the plan no longer carries the key.

**Finding (documentation, fixed).** `docs/decision-v2.md` still described
the legacy hash as accepted-and-translated and listed its retirement as
an open TODO. The code was already clean; the doc was stale and
contradicted it. Fixed in a separate commit
(`docs(decision-v2): drop the stale legacy build_constraints description`).

Result: confirmed in code; one stale doc corrected.

## 4. The test corpus is synthetic

- Delivery specs target only the inline-C services of
  `spec/support/vuln_server.rb`, compiled during the run, printing
  `FLAG{synthetic_*}` literals. Other specs use scripted stubs
  (`FLAG{stub_libc}`, `FLAG{the_flag}`) or a file the spec writes itself
  (`FLAG{orw_slot}`). Fixtures are an nmap XML sample and a facts file.
- No spec reads `lab/targets`. `spec/anti_contamination_spec.rb`
  asserts that no lab flag value appears in a spec and that no
  eval/held-out/campaign name or oracle contract exists in `lib/`, `bin/`
  or the specs.
- No held-out or evaluation target and no real CTF flag was found in the
  tree. A scan for the contamination markers found nothing.

Observations, not violations (reported so the integrator can decide):

- `lab/targets/callme` and `lab/targets/ret2csu` hold third-party public
  practice binaries (ROP Emporium) used as-is, documented in
  `lab/README.md` and `lab/Dockerfile`. They are public, not held-out, and
  no spec uses them, but they are not synthetic. This is consistent with
  "synthetic or public inputs" and inconsistent with "new targets must be
  synthetic"; no new such target was added by this work.
- The lab flags (`lab/targets/*/flag.txt`) are `FLAG{...}` phrases written
  for the lab, not real CTF flags.
- Root-level `trail.jsonl` and `engagement.md` are tracked demo artifacts
  from a local lab run (127.0.0.1, 2026-10). They name no held-out target
  but are noise; removing them is left to the integrator.
- Augure's own `packs/callme.yml` carries per-challenge magic constants
  from the public ROP Emporium challenge. That is on the Augure side and
  outside this audit; the A1 harness and the examples deliberately use
  synthetic layouts and arguments instead, and do not read those packs.

Result: confirmed. The test corpus, the new harness and the examples are
entirely synthetic.

## 5. New work in this pass

- A1: `tools/delivery_rate.rb` and the generated
  `docs/delivery-rate.md` (synthetic, in-sample, a coverage measure;
  unwired families reported as not built). `spec/delivery_rate_spec.rb`
  fails on drift.
- F1: gemspec made release-ready; `augure-profiler`, used at runtime by
  `payload_builder` and `run`, was an undeclared dependency and is now
  declared. `lictor --version` reported "unknown" and now prints the
  version. `spec/packaging_spec.rb` covers both.
- F5: `examples/` with one replayable example per built family, run by
  `spec/examples_spec.rb`.

## Summary

| Check | Result |
| --- | --- |
| Per-target exploit code in `lib/` | none found |
| Rule 4 (Lictor never selects technique) | honored |
| Rule 5 (fact-driven, no exploit code) | honored |
| Legacy `build_constraints` in code | removed |
| Legacy `build_constraints` in docs | stale text found, fixed |
| Test corpus synthetic | yes; no held-out target, no real flag |
