# AGENTS.md (lictor)

## Project

lictor: the orchestrator that carries out augure's judgments - v0.3.0+
ships: scan/acquire (ruby-nmap, the mirror), fuzzing/triage
(augure-profiler), harvest, verify, suggest, handoff + ronin
execution (opt-in reference oracle), the closed loop (outcome -> priors), JSONL trail (0600),
the build layer (measured offset, the ROP chaineur, pack layouts,
the seccomp-aware orw switch), the builder-delivered executor
(`--executor builder`: assemble from facts, deliver over the Tube,
read the flag - no ronin; single-connection leak->compute->strike via
`Lictor::Stage`/`AddressSpace`; constraints applied per
`CONTRACT-constraints.md`; typed-failure round-trip - see
`docs/decision-v2.md`), named targets (target add/--target,
the engagement model, ADR 0003), the run manifest + resume, the leak
capture, the flag-regex oracle, engagement reports (+ the defender
view), the MCP surface (lictor-mcp) and the six-target lab with the
hardening matrix + purple.sh. The operator is the authorization.

## Hard rules (enforced in code, in review, everywhere)

1. The OPERATOR is the authorization. No gates, no tokens, no allowlist
   file - all removed as friction that proves nothing (a flag or a file
   can be written by anything with shell access). The trail is the
   record; the README carries the authorized-use disclaimer.
2. Handoff (print the recipe) is the default; `plan` executes nothing.
3. Every action is trailed: decision -> rule provenance -> recipe ->
   outcome (JSONL; sequel when queries are actually needed).
4. Lictor never decides technique selection; it consumes augure.
   Outcomes feed back through `Lictor::Priors.from_trail`, never by
   touching augure's internals.
5. No exploit CODE: the exploits live in the operator's own ronin repos,
   OUTSIDE this tree, and are an opt-in reference oracle only (run by
   exact name, never selected by technique). The payload assembly (`lictor build`) is
   measurement, not invention: the offset is measured under the
   debugger, the return address comes from the facts, the shellcode
   stubs are committed assembly source. The exploit NAME always comes
   from the operator (`--ronin-exploit NAME`), matched exactly. The
   builder-delivered executor (`--executor builder`) DELIVERS those
   measured bytes and reads the flag, but it invents nothing per target:
   every address is a fact (or base+offset arithmetic over a leak and a
   `sym_addr`), the layout is data, and a missing piece is a loud typed
   failure, never a guessed constant.
6. Held-out policy: see below - no eval target, no per-target exploit,
   no campaign material in this repo.

## Held-out policy (anti-contamination)

Enforced by `spec/anti_contamination_spec.rb`; a red there is a
rejected change, never a pattern to widen.

- **Evaluation targets never enter this repo.** No eval/held-out
  target source, binary, flag, ORACLE contract or name appears in
  `lib/`, `lib/config/build_layouts.yml`, `bin/` or the specs. Specs use
  synthetic binaries (the profiler's binary builder) and synthetic
  packs; no spec embeds a lab target's real flag.
- **No per-target exploit code.** No hand-written ronin exploit (no
  `Ronin::Exploits::Exploit` subclass) lives here. The only generator
  is the review-first scaffold template.
- **Ronin is an external, opt-in reference oracle.** The operator's
  exploits live in their own repo outside lictor. `run` executes one
  only when the operator names it exactly (`--executor ronin
  --ronin-exploit NAME`, or `reference_oracle: true` + `ronin_exploit:`
  in `lictor.yml`). Lictor never picks an exploit from the decided
  technique, and a benchmark never grades lictor on that oracle.
- **The builder is honest.** A technique without a real build layout
  reports "no build layout"; no alias pretends a technique is built.
- **The ranking is augure's.** Lictor does not walk, reorder or filter
  augure's ranking to find something it can execute (rule 4).
- **Campaign material stays out**: training/eval targets, GRPO or
  reward glue, benchmark telemetry exports belong in a separate
  campaign repo.


## Commands

- Test: `bundle exec rspec` (all green required)
- Lint: `bundle exec standardrb` (zero offenses required)
- CLI: `bundle exec ruby bin/lictor --help`

## Workflow

Same as augure: TDD first, conventional commits (English, atomic),
CHANGELOG [Unreleased] per change, SemVer 0.x, main stays green. Ruby 3.4+
via mise. `main` is protected (repository ruleset): every change lands
through a pull request - see `CONTRIBUTING.md`.

## Gotchas

- augure resolves from `../augure` locally, `./augure` in CI (the Gemfile
  picks whichever exists; no Gemfile.lock, it is path-dependent).
- Trail JSON round-trips symbol keys to strings: Trail#runs and
  Lictor::Report normalize for that.
- The msfconsole-era tests were migrated; anything mentioning msfrpcd in
  code is a regression - it is an optional arsenal, not the path.
- The external ronin repo: `ronin-repos install <url-or-path> --name
  my-exploits` (or `LICTOR_RONIN_REPO=... sh lab/setup.sh`); then
  `ronin-exploits list` gives the exact names `--ronin-exploit` takes.
