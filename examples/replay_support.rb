# frozen_string_literal: true

# Shared replay for the examples: facts in -> Augure's decision -> the
# builder assembles the payload FROM FACTS -> delivered to a SYNTHETIC
# service (spec/support/vuln_server.rb) -> the flag literal comes out.
#
# Everything here is synthetic: inline C compiled on the spot, a
# FLAG{synthetic_*} literal we invented. No held-out target, no real flag.
# Needs gcc and nm. Run an example with:  bundle exec ruby examples/<name>.rb
require_relative "../tools/delivery_rate"

module Replay
  module_function

  def run(name, out: $stdout)
    family = DeliveryRate.families.find { |f| f.name == name } or raise ArgumentError, "unknown family #{name}"
    bin = family.server.call
    facts = family.facts.call(bin)

    out.puts "== #{family.name} (synthetic service, in-sample) =="
    out.puts "-- 1. facts in"
    out.puts facts
    decision = Lictor::Handoff.plan(facts: facts, seed: DeliveryRate::DECISION_SEED)
    out.puts "-- 2. Augure's decision"
    out.puts "selected: #{decision[:selected].inspect}   applicable: #{decision[:applicable].inspect}"
    out.puts "(Lictor delivers under `#{family.technique}`; it never selects a technique)"
    out.puts "-- 3. layout (data, from the pack's build: shape)"
    family.layout.each { |slot| out.puts "  #{slot.join(" ")}" }

    server, port, thread = VulnServer.serve(bin)
    begin
      pack = DeliveryRate::Layout.new(family.technique, family.layout)
      constraints = (decision[:selected] == family.technique) ? decision[:constraints] : []
      result = Lictor::BuilderExecutor.new.execute(target: "127.0.0.1:#{port}", technique: family.technique,
        facts: facts, binary: bin, packs: [pack], constraints: constraints, flag_regex: DeliveryRate::FLAG_RE)
    ensure
      VulnServer.stop(server, thread)
    end

    build = result[:build] || {}
    out.puts "-- 4. payload built from facts"
    out.puts "size: #{build[:size].inspect} bytes   offset: #{build[:offset].inspect} (source: #{build[:offset_source] || "n/a"})"
    Array(build[:words]).each { |w| out.puts format("  word 0x%x", w) }
    out.puts "-- 5. delivered over a socket; the service answered"
    out.puts "flag: #{result[:flag].inspect}   reason: #{result[:reason]}"
    ok = result[:success] && result[:flag] == family.flag
    out.puts(ok ? "OK: flag read back" : "FAILED: #{result[:detail]}")
    ok
  end
end
