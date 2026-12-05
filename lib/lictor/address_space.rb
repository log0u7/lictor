# frozen_string_literal: true

module Lictor
  class AddressSpaceError < StandardError; end

  # Base/offset arithmetic over ONE process image, driven by facts.
  #
  # A leak hands over a symbol's RUNTIME address (a leaked_address fact,
  # observed live). The SAME symbol's STATIC module offset is the
  # binary's own (a sym_addr / plt_addr / got_addr fact the profiler
  # measured). The module base is their difference:
  #
  #   base   = leaked(anchor) - static_off(anchor)
  #   target = base + static_off(target)
  #
  # Never a per-target constant: both numbers come from facts - one from
  # the service (runtime), one from the binary (static). The anchor and
  # the target must live in the SAME module (the arithmetic is only valid
  # within one base). libc targets need the libc symbol offsets as facts
  # too (today: operator --param, or a future libc-offset predicate -
  # see docs/decision-v2.md "Gaps").
  class AddressSpace
    attr_reader :base, :anchor_name, :anchor_runtime, :anchor_offset

    def initialize(base, anchor_name: nil, anchor_runtime: nil, anchor_offset: nil)
      @base = base
      @anchor_name = anchor_name
      @anchor_runtime = anchor_runtime
      @anchor_offset = anchor_offset
    end

    # Anchor from a leaked runtime value and the same symbol's static
    # offset. Both are integers pulled from facts by the caller.
    def self.anchor(name:, runtime:, static_off:)
      raise AddressSpaceError, "negative base: #{name} leaked 0x#{runtime.to_s(16)} < its static offset 0x#{static_off.to_s(16)}" if runtime < static_off

      new(runtime - static_off, anchor_name: name, anchor_runtime: runtime, anchor_offset: static_off)
    end

    # The runtime address of a symbol at the given static offset.
    def at(static_off)
      @base + static_off
    end
  end
end
