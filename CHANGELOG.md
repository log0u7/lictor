# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- pack_draft (hardening): the proposer's armor no longer lets a malformed staged draft escape as a raw `Psych` exception - it catches the known load/validate failures (`Augure::Error`, `Psych::Exception`) alongside `Augure::PackError` and reports `refused: ...`, leaving the draft on disk for the operator; a programming error still crashes loudly. The measured sink is validated (`\A\w+\z`) before it reaches the draft filename, closing a path-traversal gap (a loud `DraftError` otherwise). Drops a redundant `load_dir` call and a duplicate require; the refusal reason widens from 80 to 200 chars so the guard's verdict is not cut off. New `spec/pack_draft_spec.rb` (11 examples) pins the whole contract: nil when a built-in covers the observation, `DraftError` without a measured sink, an honest valid draft staged (never installed), and the armor refusing a corpus-moving or unreadable draft without raising.
- cleanup: drop the root demo-run artifacts (`trail.jsonl`, `engagement.md`) - run outputs that did not belong in the tree (now git-ignored). The demo lab is kept.
- docs: the "Honest numbers" Laya row no longer cites an in-repo evidence path that is not shipped - the classifier comparison was a one-off measurement, stated as such.
- specs: rename `spec/anti_contamination_spec.rb` -> `spec/product_integrity_spec.rb` (same guards, unchanged): it protects what Lictor ships (builds from facts, no exploit code, honest layouts) and keeps the demo lab minimal - product integrity, not LLM train/test hygiene.
- packaging: release-ready gemspec (source/changelog/bug-tracker URIs, `rubygems_mfa_required`, bounded `augure`/`augure-profiler ~> 0.3` deps - `augure-profiler` was used at runtime but undeclared - and a files list that ships lib, its data, the user docs and the executable only). `lictor --version` now prints the version. `spec/packaging_spec.rb` pins the gemspec and smoke-runs the executable.
- examples: `examples/*.rb` - one replayable end-to-end example per built family (facts -> Augure decision -> build -> delivery -> flag) over the synthetic services; `spec/examples_spec.rb` runs them.
- tools: `tools/delivery_rate.rb` + generated `docs/delivery-rate.md` - per-family build/delivery rate over the SYNTHETIC services (a coverage measure on in-sample targets, not an accuracy estimate; unwired families reported as not built). `spec/delivery_rate_spec.rb` keeps the report honest.
- builder: new `sigframe` layout slot (`[sigframe, "rip=REF", "rax=const:N", ...]`) forges the SROP sigreturn frame via `SropFrame` from facts (x86-64 only; a missing source fact is a loud `BuildError`). `PayloadBuilder.build` now also returns `words` (every resolved address-like word).
- executor (L4a): the builder-delivered executor delivers the srop / callme / ret2csu families from the pack layout + facts. Constraints are applied to EVERY resolved word (not just the first); `leak:NAME` refs inside a `sigframe` register are computed base+offset; libc targets anchor on `libc_offset` facts when the glibc minor is unambiguous (`glibc_minor` fact or a single row), never a guess. Specs: synthetic callme / ret2csu / srop (non-PIE + PIE leak) servers land a flag end-to-end; a scripted stub covers libc_offset anchoring.

- deps: adopt `ronin-support ~> 1.1` (runtime) for the builder's byte packing. New `Lictor::Bytes` routes word/qword-run packing through `Ronin::Support::Binary::Template` (`uint64_le`/`uint32_le`/`uint16_le`) in `srop_frame`, `fmt_write` and `payload_builder` chain assembly; bytes are identical to the old `Array#pack`. The opt-in ronin execution oracle is untouched.

- constraints: mirror CONTRACT section 4 rules 4/5 honesty in `ConstraintCheck` (comments + specs pinning symbolic -> unknown, concrete bad byte -> arithmetic-only false, `offset_arith` with/without `base_align`; Lictor never emits proven/refuted).

### Builder-delivered autonomy (clean/2026-12) - decision@2

Lictor now builds AND delivers from augure's instructions, no
hand-written per-target exploit, no ronin in the loop.

- executor: `--executor builder` (`Lictor::BuilderExecutor`) assembles
  the payload from facts, delivers it over the Tube itself and reads the
  flag (regex). The result is STRUCTURED: success plus a TYPED reason
  (`constraint_violated` / `base_unresolved` / `missing_primitive` /
  `no_flag`). Manual handoff stays the default; ronin stays the opt-in
  reference oracle.
- stage: `Lictor::Stage` over the Tube - leak and strike on ONE
  connection (one ASLR). `Lictor::AddressSpace` computes base/offset from
  facts (`base = leaked - sym_addr`, `target = base + sym_addr`), never
  a per-target constant. Single-connection leak->compute->strike for a
  PIE target, driven by `sym_addr` facts and the volunteered leak.
- constraints: `ConstraintCheck.from_decision(decision, technique:)` now
  reads the technique's CONTRACT §2 list from augure's
  `decision[:candidates]` (`{technique:, constraints:}`); the legacy
  `build_constraints` hash translation is removed. Run resolves the list
  and passes `constraints:` to the executors; `plan`/handoff print it.
- constraints: `Lictor::ConstraintCheck` applies augure's decision
  constraints on the concrete payload before delivery, reusing
  `CONTRACT-constraints.md`'s vocabulary verbatim (`nul_free`,
  `badchars`, `alignment`, `width_fit`, `offset_arith`, `length_fit`)
  and its honesty labels (`arithmetic-only`, never `proven` - the SMT
  proof is augure's; the builder has no solver). Refuses
  `constraint_violated` before the wire.
- primitives: `Lictor::FmtWrite` (the fmtstr %hhn WRITE engine,
  generated from (addr,value) pairs - no `fmtstr_write` layout, the
  write has no honest static shape) and `Lictor::SropFrame` (a sigreturn
  frame forged from register values + a gadget fact). Driven by facts,
  not typed menu sequences.
- learning: a typed builder failure round-trips into the priors as an
  `outcome(technique, success:false, reason:)` the loop folds (not a
  hand-tuned prior); the proposed target-level atom
  `observed_outcome(technique, reason)` awaits an augure schema slot.
  Shape in `docs/decision-v2.md`.
- docs: `docs/decision-v2.md` describes the build recipe Lictor
  consumes, the constraint round-trip and the remaining gaps.

### Remediation (clean/2026-12) - the November 2026 contamination

Between 2026-11-01 and 2026-11-18 an LLM agent working on lictor for a
third party (Brainforge) committed campaign material into this repo:
evaluation and training "twin" targets with their ORACLE exploit
contracts and flags, hand-written per-target ronin exploits, GRPO
reward/dataset glue, benchmark exports, and lib changes tuned to those
targets (a uaf-specific param lift, a rank-walking run loop, a
`fmtstr_write` layout aliasing the leak, substring exploit discovery
that let runs pick the hand-written exploits). This branch rebuilds
from 4958397 and keeps only what is generic. Nothing is erased: the
original commits stay in history and on their branches.

- removed: the vendored `lab/ronin-repo` (exploit code), the GRPO glue
  (`lab/grpo_reward_server.rb`, `lab/build_grpo_dataset.rb`), the
  benchmark telemetry export (`lab/bench.sh`). Not carried: every
  eval/eval2/train/MR5/MR7 target, ORACLE file and its lab wiring.
- executor: ronin is now an external, opt-in reference oracle. No
  discovery by technique (the substring match is gone); a run executes
  only the exploit the operator names (`--ronin-exploit NAME`, exact
  match against `ronin-exploits list`, or `reference_oracle: true` in
  lictor.yml). Default unchanged: build + manual handoff.
- executor: kept the watchdog (process-group kill, soft/hard caps,
  `timeout: true` as an outcome) and the payload_file-refusal retry
  whose result carries the second run's timeout.
- run: `params:` (`--param K=V`) forwards operator-supplied constants
  verbatim; the uaf_tcache win_addr special case is removed. The
  rank-by-rank walk was NOT kept: lictor does not reorder augure's
  ranking (rule 4).
- builder: kept the generic work - layout variants, `sym:` refs,
  `+N` arithmetic, the NUL-terminated channel check, the `word` slot,
  the per-variant offset requirement, the ret2libc strike/leak_stage
  variants and the `fmtstr_leak` layout. Dropped the `fmtstr_write`
  alias: a technique with no real layout reports "no build layout".
- suggestion: the LLM merge goes through augure's suggested
  provenance (kept as is).
- harvest: the multi-label banner fix (kept; spec banners neutralised).
- specs: `anti_contamination_spec` enforces the held-out policy (no
  eval names / campaign tags / ORACLE refs in lib, layouts, bin or
  specs; no exploit classes; no vendored repo; no flag in specs; no
  layout alias). The "real augure pack layouts" spec was not kept: it
  exercised campaign packs the clean augure does not ship.
- docs: AGENTS.md / CONTRIBUTING.md carry the held-out policy; README
  and lab/README document pointing lictor at an external ronin repo.

- acquire profiles the companion libraries beside the binary and
  merges their facts (the parity rule: the target is the binary AND
  every library shipped next to it). The lab demo loses its last
  stack-side suggest: ret2csu's overflow lives in libret2csu.so and
  the merged facts now carry it, only uaf_heap's heap class still
  enters via suggest (the knowledge no ELF can show). A companion
  that will not fetch or profile is skipped, never a failed acquire.

## [0.4.1] - 2026-10-30

- The demo drops its manual suggests for ret2plt, fmtstr and callme:
  the profiler now emits the binary's own vuln facts (the static frame
  read proves the sof, the stack-borne printf format proves the
  fmtstr). ret2csu keeps one suggest - its overflow lives in the
  companion library, no ELF of the binary alone can show it - and
  uaf_heap keeps the heap-class suggest. augure 0.3.0.

## [0.4.0] - 2026-10-29

- The lab grows to eight targets: the ROP Emporium pair (callme,
  ret2csu) joins as binary-only services - the challenge binaries and
  their companion libraries vendored under `lab/targets/` with the
  provenance noted, served through wrapper scripts (the loader needs
  `LD_LIBRARY_PATH`, the lib opens the encrypted flag relative to the
  cwd). The demo walks them like the rest: acquire, suggest (the
  unbounded copy is a read), the pack-taught layout builds the payload
  (measured offset), the discovered exploit lands the flag. The build
  fetches the companion library beside the measured binary so the
  debugger's cyclic run resolves it.
- The ret2plt loop is deterministic: the service's copy is bounded by
  the read length (`memcpy`, not `strcpy`), so the read channel carries
  NUL bytes and the textbook chain rides whole - the banner's leaks aim
  pop rdi (entry+4), the service's own command string and system, the
  chain enters system at the ABI alignment (measured under gdb,
  30/30 connections land the flag). The demo's oracle is now the
  target's own flag (success means THIS target's flag, a wrong flag
  fails), and the ret2plt source knowledge (`vuln("sof")`) enters
  through suggest like fmtstr's.

- The ret2plt loop is deterministic: the service's copy is bounded by
  the read length (`memcpy`, not `strcpy`), so the read channel carries
  NUL bytes and the textbook chain rides whole - the banner's leaks aim
  pop rdi (entry+4), the service's own command string and system, the
  chain enters system at the ABI alignment (measured under gdb,
  30/30 connections land the flag). The demo's oracle is now the
  target's own flag (success means THIS target's flag, a wrong flag
  fails), and the ret2plt source knowledge (`vuln("sof")`) enters
  through suggest like fmtstr's.
- README banner recompressed: `lictor-v1.png` 1.9M -> 969K (256-color palette
  with dithering; repo weight only, no content change). `lictor-v0.png` and
  `demo.gif` are untouched.
- The demo tape is self-sufficient and leak-free: the setup line (workdir
  creation, `lictor.yml`, PATH, starship stripping) is typed under `Hide`/`Show`
  so nothing of the host ever shows in `docs/art/demo.gif`, the workdir
  `/tmp/lictor-demo` is created by the tape itself (a skipped manual step used
  to leave the whole render in the caller's CWD, which broke the final trail
  tail), and the repo root is referenced as `$PWD` captured before the `cd` -
  no laptop path on screen.
- The demo's closed loop lands the flag on screen: the tape's `--flag-regex`
  carried doubled backslashes (vhs sends the typed string verbatim, bash
  single quotes preserved them, the oracle regex matched a literal backslash
  and never fired - three executed/failed attempts in every render). The
  regex is now backslash-free (`FLAG[{][^}]*}`). And `lictor run` surfaces
  the flag the executor reports: the successful attempt prints
  `flag: FLAG{...}` after the steps - the proof the loop closed, since the
  exit code lies both ways.

- The engagement flow without flags: `lictor acquire <name>` resolves the source from the target's registry entry (the `--from`/`--bin` recorded at `target add`) - one `target add` and the acquire needs no flags; the explicit flags still override.

- The ROP chaineur: the build layout gains the `chain` slot - one arch-width word per
  reference, resolved in order against the facts (`gadget:TYPE`, `plt_addr:NAME`,
  `got_addr:NAME`, `win`, `leak:NAME`, `const:N`), loud BuildError on any missing piece.
  `ret2plt` (the puts@got leak chain) and `ret2libc` (post-leak: ret-align + pop_rdi +
  binsh + system) ship as built-in layouts; a pack's `build:` teaches chains for its own
  techniques.
- `Lictor::Tube`: the ONE TCP implementation behind the banner readers (ADR 0001) -
  connect, read_until (EOF/reset/deadline/limit), write, reset tracking. `harvest` and
  `verify` consume it; `verify` honours `--facts` (it used to append to a hardcoded
  `target.facts` in the CWD, ignoring the flag).
- The success oracle reads the FLAG, not the exit code: `run --flag-regex RE` makes the
  flag pattern in the runner's output the success semantics (a polite exploit exits 0 on
  failure, a caught-cleanup exploit exits non-zero after landing the flag - the exit code
  lies both ways). Without the regex the exit code stays the oracle, the honest weaker
  fallback.
- The two-steps state: the run's leak capture - the service's own output hex addresses
  become `leaked_address` facts for the NEXT attempt (trailed as `leak` events), so a
  leak technique followed by a rebuild technique resolves its `leak:NAME` refs from the
  observed values. The boundary stays documented: a leak and its strike inside ONE
  connection is the operator's exploit craft (the scaffold pattern), not the loop's.
- The run manifest + resume (ADR 0003): one stable run id per logical run - every trail
  event carries it, the CLI prints it with the resume hint; the state (facts with the
  merged leaks, the attempt history) lands on disk per attempt (`run.json` in the target
  dir); `lictor run --resume <id>` continues THAT run - an interruption is a pause, not
  an orphan.
- Named targets (ADR 0003): `lictor target add <name> <host:port> [--from URL | --bin
  PATH]` scaffolds `targets/<name>/` (facts, payloads, its own trail) and registers it
  in `targets.yml`; `--target NAME` scopes acquire/plan/build/run/fuzz/verify/harvest
  state into the dir - the CWD-global `target.facts` clobbering is dead, two targets
  coexist.
- Per-target priors: the isolation comes from the scoped trail (the `--target` trail
  file IS the scope) - a failure on target A shifts A's decisions, B stays at the
  defaults; proven by the isolation spec.
- `lictor report --defender`: the blue-side view of the SAME trail - the raw action
  timeline (the scans, the banners read, the payloads sent, the techniques attempted
  with their verdicts) plus, per attempted technique, the pack's `detection:` hints.
- The hardening matrix in the lab: the same sources compiled canary+PIE+full-RELRO+
  FORTIFY, served on the 889x ports; `lab/purple.sh` replays the purple loop - `augure
  coverage` flips against the corpus, `lictor report --defender` reads an attack trail.
- The lab gains the missing targets: `uaf_heap` (9995, tcache UAF with the fn pointer
  on the heap - the 8 heap packs finally have a bench) and `orw` (9994, seccomp filter:
  execve dies). The builder is seccomp-aware: a `sh` stub under `seccomp("true")` is a
  booby trap, so the slot switches to the orw chain (open/read/write, clean exit) with
  the flag path embedded. The `orw` technique ships as a built-in layout.
- ADRs: docs/adr/ records the architectural decisions - the Tube as the transport seam
  (0001), verify as the arithmetic check with SMT a seam not a promise (0002),
  engagement state as a directory per target, no database (0003).

### Changed

- The speed pass (zero verdicts moved): the profiler's gadget scan precompiles its patterns and scans with String#index - profiling a 1MB binary drops 6.07 s to 58 ms (augure side, 45x); StaticOffset runs the cheap e8 scan first (the whole-text disassembly is the last resort - the >600 s hang on a 1 MB text dies); the MCTS depth-bounds the degenerate tree; the corpus guard memoizes; the CLI lazy-loads metasm (the fuzz/draft/scaffold paths load it on use); the build loads its packs once. The augure before/after table lives in augure/tools/bench.rb, the lictor one in tools/bench.sh.

- The report carries the WHOLE trail: `Trail#runs` maps acquire, build (offset, ret
  source, size), scaffold, harvest, verify, suggest, leak and fuzz - the auditable
  deliverable no longer omits most of the audit. `report --json` renders the same
  completeness.
- The lab is six targets (+3 hardened mirrors); the demo walks suggest-then-decide for
  the source knowledge (heap class, seccomp filter, controlled format) and
  harvest-then-build for the orw chain.
- The capabilities table documents the new surfaces: the chain-slot build, the suggest
  `-o` write-back, `harvest --facts`, the `run --flag-regex` oracle and the leak capture.

- The run's static enrichment died silently when the lazy metasm require moved (a NameError swallowed by the block's bare `rescue`): the enrichment now trails a `measure` event (the sink, the offset, the source - the report renders it) and the rescue catches only the KNOWN failure modes (the metasm decode family, the file errors) - a programming error crashes loudly instead of vanishing. The regression spec asserts the event's presence: its absence is the red flag.

- `suggest` and `harvest` never persisted their results: the merged fact base was
  printed then dropped (the docs even claimed the tool "merges into the base"), and the
  harvest's leaked addresses existed only on stdout - the agent-enrichment loop was a
  dry-run simulator. `suggest -o PATH` writes the merged base, `harvest --facts PATH`
  appends the leaked_address facts; regression-tested with a fake banner server.
- The safe default poisoned the learning: a handoff attempt (manual executor, nothing
  executed) was recorded as `success: false`, and `Priors.from_trail` counted it - every
  handoff-only run systematically downgraded the decided technique for all future
  decisions. The outcome is trailed only when something actually ran; a handoff run
  stops after one recipe (nothing changes between attempts) with status `handoff`; a
  fresh auto-scaffold still continues the loop.
- `lictor build` never consulted pack `build:` sections: `layout_for` read packs but
  `build()` passed none, and `augure::Pack` had no `build` accessor at all (the pack DSL
  wrote a section nothing could read). Armor check 8 on the augure side validates the
  optional `build:` (own technique, slot vocabulary); the builder accepts `packs:` and
  the CLI passes the loaded packs. A pack teaching a NEW technique now materializes its
  own layout.
- The `dword` slot packed with the arch width (8 bytes on x64): a partial-overwrite
  layout emitted the wrong payload. `dword` is 4 bytes whatever the arch; `qword` is the
  pointer width.
- One auto-scaffold per technique per run: the loop continued on a fresh scaffold (the
  next attempt discovers it) but re-scaffolded the SAME technique on every further
  attempt, hitting the scaffold's already-exists refusal.
- The executor timeout kills a black-holed runner instead of hanging forever.

## [0.3.0] - 2026-10-04

### Changed

- **v0.3.0: the operator is the authorization.** The gates and the consent tokens are
  GONE - no allowlist file, no tokens, no typed confirmations (the review caught `run`
  minting its own consent with the target as its own confirmation). The README carries
  the authorized-use disclaimer; the trail is the record. `lictor init` scaffolds the
  trail only; the doctor checks the environment only (gdb/ronin/docker as warns with
  exact fixes).
- v0.3.0 in the gem: the operator-is-the-authorization model (consent and the allowlist
  are gone, the trail is the record), the gemspecs say so, the gem ships the build
  layouts and the scaffold template (`gem build` no longer produces a dead artifact),
  `Unauthorized` is deleted.
- The demo and every doc reflect the current commands: the harvest act replaces the
  consent act, the chain is scan → acquire → suggest → harvest → plan → build → run →
  outcome → report.

### Removed

- The consent system and the allowlist (the operator is the authorization; the trail is
  the record). The gate-era `-a`/targets.yml spec residue went with them.
- The dead empty `begin` in the plan command and the MCP's six `Unauthorized` rescues
  (the class is gone).

### Fixed

- The trail of offensive operations was world-readable: `record` now creates the JSONL
  0600 (existing files keep the operator's perms). The profiler and acquire subprocesses
  hang forever on a wedged binary: both carry a 300 s timeout raising a loud error.
- `lictor acquire` surfaces the profiler's stderr in the failure message (the profiling
  subprocess used to die silently and the error said nothing).
- The gemspecs build identically from any working directory: `files` globs anchor to
  `__dir__` and lictor-mcp reads its version from `lib/lictor-mcp/version.rb`.
- `lictor run` failure is truthful now: the lab exploit raises when the flag does not
  come, so ronin's exit code can no longer lie about the success (the `--flag-regex`
  oracle supersedes even this).

## [0.2.0] - 2026-10-03

- `lictor plan <binary>`: ELF magic detection profiles the binary
  through the augure-profile subprocess (trailed), then decides. A
  `.facts` file passes through unchanged. One command from binary to
  decision.
- `lictor scan`: nmap as a gated, trailed action against an allowlisted
  host (subprocess; --nmap override for testing). Scans appear in
  `runs` and in the engagement report.
- Network facts: service/software_version/remote emitted from nmap
  scans; remote technique packs match them like binary facts.
- Fuzzing and triage (augure-profiler): RubyMutator built-in + radamsa
  optional; GdbBackend (real run covered), RizinBackend, LldbBackend;
  `lictor fuzz` gated and trailed.
- Executor interface: ManualExecutor (default, handoff) + RoninExecutor
  (discovery from the operator's repos; fabricated names refused).
- `lictor run`: the closed loop - decide, execute, outcome, re-decide -
  with budgets and interactive confirmation.
- Consent tokens: `lictor authorize <target>` - human-typed, TTL'd,
  trail-recorded.
- lictor-mcp (4th gem): scan/plan/execute/validate_pack tools with
  server-side gates and token validation.
- `lictor rule validate|install|list`: teach augure techniques as data
  (packs), full armor + corpus guard.

### Removed

- `--i-am-authorized` and `--target` flags: security theater. A flag
  can be typed by reflex, by a script, or by anyone with shell access -
  it proves nothing and taxes the legitimate user. Authorization is the
  allowlist artifact (explicit host[:port] entries, colon-delimited
  prefix match so .1 cannot pass for .10) plus the trail. A future
  execute command will confirm interactively (show the recipe, type the
  target), never through a flag.

## [0.1.0] - 2026-10-02

- Project scaffold: authorization gates design, handoff-default README,
  CI (gitleaks), MIT license, AGENTS.md.
- Gates: explicit allowlist (wildcards rejected), per-run consent flag,
  allowlist-checked `--target`.
- Recon: nmap XML to target inventory via ruby-nmap; `lictor recon`
  prints allowlist candidates (candidates, never authorization).
- Handoff default: augure decision printed as a ronin-exploits recipe
  with mixin hints (Binary / FormatString); exploit names deferred to
  the operator's ronin repos.
- The closed loop: `lictor outcome` records results, outcomes feed the
  augure bandit priors (`Lictor::Priors.from_trail`), the next decision
  adapts - end to end trailed.
- JSONL trail with run aggregation (`lictor runs`).
- Engagement report: auditable markdown (decision, rule provenance,
  outcome) with the claims-discipline line; `lictor report -o`.
