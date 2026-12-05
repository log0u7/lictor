# frozen_string_literal: true

module Lictor
  # decision@2's constraint half. Lictor APPLIES the constraint language
  # augure decided (CONTRACT-constraints.md, the single source of truth);
  # it does not invent a parallel one. The SMT PROVING lives in augure
  # (its check registry, solver-backed, labelled `proven`/`refuted`);
  # Lictor re-runs the SAME checks on the CONCRETE payload it assembled,
  # over the arithmetic fast path (no solver in the builder), and MUST
  # keep the contract's honesty labels:
  #
  #   proven          - a solver returned sat on a CONCRETE value (augure
  #                     only; Lictor has no solver and NEVER emits this)
  #   refuted         - a solver returned unsat (augure only; never here)
  #   arithmetic-only - no solver; the fast path decided it (true/false).
  #                     This is the ONLY decisive label Lictor emits.
  #   unknown         - a value is still symbolic and no solver decided;
  #                     feasible is nil, NEVER a silent pass
  #
  # Mirrors CONTRACT section 4 rules 4 and 5: a solver `sat` on a
  # SYMBOLIC (null) value is only `unknown`, not proven (augure's side);
  # `offset_arith` WITHOUT `base_align` is trivially satisfiable, so it is
  # `arithmetic-only` true (the solver is not consulted), and only WITH
  # `base_align` is it decisive. Lictor's rechecks follow the same shape.
  #
  # The six kinds are the contract's §2 vocabulary, verbatim:
  #   nul_free, badchars, alignment, width_fit, offset_arith, length_fit
  #
  # A constraint is a Hash keyed by "kind" (§2). A symbolic field is nil;
  # Lictor PINS it from the concrete payload (context) before the check,
  # which is why its re-check is decisive (arithmetic-only true/false)
  # rather than unknown - the built slot words are concrete.
  module ConstraintCheck
    KINDS = %w[nul_free badchars alignment width_fit offset_arith length_fit].freeze

    module_function

    # Pull the chosen technique's §2 constraint list out of an augure
    # decision: decision[:candidates] is one {technique:, constraints:}
    # entry per applicable technique (CONTRACT-constraints.md §6); the
    # constraints are already §2 objects. Symbol or string keys. An
    # absent surface or unknown technique yields [] (nothing imposed).
    def from_decision(decision, technique: nil)
      return [] unless decision.is_a?(Hash) && technique

      candidates = decision[:candidates] || decision["candidates"]
      return [] unless candidates.is_a?(Array)

      entry = candidates.find do |c|
        c.is_a?(Hash) && (c[:technique] || c["technique"]).to_s == technique.to_s
      end
      Array(entry && (entry[:constraints] || entry["constraints"]))
    end

    # @param constraints [Array<Hash>] §2 objects
    # @param context [Hash] concrete fill-ins from the built payload:
    #   :word (a resolved address slot), :words (all address slots),
    #   :value, :addr, :length
    # @return [Hash] {ok:, results: [{kind, slot, status, feasible, detail}],
    #   blocking: [results with feasible == false]}
    def check(constraints:, context: {})
      results = Array(constraints).flat_map { |c| check_one(c, context) }
      blocking = results.select { |r| r[:feasible] == false }
      {ok: blocking.empty?, results: results, blocking: blocking,
       unknown: results.select { |r| r[:feasible].nil? }}
    end

    # One constraint may fan out over several concrete words (a symbolic
    # nul_free/badchars pinned to every address slot of the payload).
    def check_one(c, context)
      c = stringify(c)
      kind = c["kind"]
      return [unknown(kind, c["slot"], "unknown constraint kind #{kind.inspect}")] unless KINDS.include?(kind)

      send("check_#{kind}", c, context)
    end

    # --- the six kinds (§2 "holds iff"): feasible true == precondition holds

    def check_nul_free(c, context)
      width = (c["width"] || 8).to_i
      words = pin_words(c, "word", context)
      return [unknown("nul_free", c["slot"], "symbolic word, no solver")] if words.empty?

      words.map do |w|
        bad = (0...width).find { |i| ((w >> (8 * i)) & 0xff).zero? }
        feasible = bad.nil?
        arithmetic("nul_free", c["slot"], feasible,
          feasible ? nil : "0x#{w.to_s(16)} has a NUL in its low #{width} bytes (byte #{bad}) - the channel truncates there")
      end
    end

    def check_badchars(c, context)
      bytes = Array(c["bytes"]).map(&:to_i)
      return [arithmetic("badchars", c["slot"], true, nil)] if bytes.empty?

      width = (c["width"] || 8).to_i
      words = pin_words(c, "word", context)
      return [unknown("badchars", c["slot"], "symbolic word, no solver")] if words.empty?

      words.map do |w|
        hit = (0...width).find { |i| bytes.include?((w >> (8 * i)) & 0xff) }
        feasible = hit.nil?
        arithmetic("badchars", c["slot"], feasible,
          feasible ? nil : "0x#{w.to_s(16)} carries a bad byte in lane #{hit}")
      end
    end

    def check_alignment(c, context)
      modulus = (c["modulus"] || 1).to_i
      addr = concrete(c["addr"], context[:addr])
      return [unknown("alignment", c["slot"], "symbolic addr, no solver")] if addr.nil?
      return [arithmetic("alignment", c["slot"], true, nil)] if modulus <= 1

      feasible = (addr % modulus).zero?
      [arithmetic("alignment", c["slot"], feasible,
        feasible ? nil : "0x#{addr.to_s(16)} is not #{modulus}-aligned (rsp misalignment faults movaps)")]
    end

    def check_width_fit(c, context)
      bytes = (c["bytes"] || 8).to_i
      value = concrete(c["value"], context[:value])
      return [unknown("width_fit", c["slot"], "symbolic value, no solver")] if value.nil?

      feasible = bytes >= 8 || (value >= 0 && value < (1 << (8 * bytes)))
      [arithmetic("width_fit", c["slot"], feasible,
        feasible ? nil : "0x#{value.to_s(16)} does not fit #{bytes} bytes")]
    end

    def check_offset_arith(c, _context)
      # CONTRACT section 4 rule 5: target == base + k for a SYMBOLIC base
      # is trivially satisfiable (base = target - k) -> arithmetic-only
      # true, no strong claim; only WITH base_align is it decisive (does
      # that base meet the alignment?).
      target = c["target"]&.to_i
      return [unknown("offset_arith", c["slot"], "no target")] if target.nil?

      k = (c["k"] || 0).to_i
      align = c["base_align"]&.to_i
      return [arithmetic("offset_arith", c["slot"], true, nil)] unless align

      base = target - k
      feasible = base >= 0 && (base % align).zero?
      [arithmetic("offset_arith", c["slot"], feasible,
        feasible ? nil : "base 0x#{base.to_s(16)} (target-k) is not #{align}-aligned")]
    end

    def check_length_fit(c, context)
      buffer = c["buffer"]&.to_i
      length = concrete(c["length"], context[:length])
      return [unknown("length_fit", c["slot"], "symbolic length, no solver")] if length.nil? || buffer.nil?

      feasible = length <= buffer
      [arithmetic("length_fit", c["slot"], feasible,
        feasible ? nil : "the payload is #{length} bytes, over the #{buffer}-byte buffer")]
    end

    # --- helpers

    # the concrete words to run a byte check on: the constraint's own
    # `word` if concrete, else (symbolic) every address slot the payload
    # resolved (context[:words]) or the single context[:word].
    def pin_words(c, field, context)
      w = c[field]
      return [w.to_i] if w.is_a?(Integer) || (w.is_a?(String) && w =~ /\A\d+\z/)

      Array(context[:words]).map(&:to_i) + [context[:word]].compact.map(&:to_i)
    end

    def concrete(field_value, fallback)
      return field_value.to_i if field_value.is_a?(Integer)

      fallback&.to_i
    end

    def stringify(c)
      return c unless c.respond_to?(:transform_keys)

      c.transform_keys(&:to_s)
    end

    def arithmetic(kind, slot, feasible, detail)
      {kind: kind, slot: slot, status: "arithmetic-only", feasible: feasible, detail: detail}
    end

    def unknown(kind, slot, detail)
      {kind: kind, slot: slot, status: "unknown", feasible: nil, detail: detail}
    end
  end
end
