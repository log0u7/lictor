# frozen_string_literal: true

require "lictor"
require_relative "support/vuln_server"

# The loop closed WITHOUT ronin: augure decides, the builder assembles
# from facts, this executor DELIVERS over the Tube and reads the flag.
# End-to-end against SYNTHETIC vulnerable services (compiled + served in
# the spec) - never an evaluation target.
RSpec.describe Lictor::BuilderExecutor do
  let(:exec) { described_class.new }
  let(:flag_re) { 'FLAG\{[^}]+\}' }

  describe "single-stage ret2win (non-PIE): build, deliver, read the flag" do
    before do
      @bin = VulnServer.ret2win
      @win = VulnServer.sym_offset(@bin, "win")
      @server, @port, @th = VulnServer.serve(@bin)
    end

    after { VulnServer.stop(@server, @th) }

    it "delivers the built payload and reads the flag back (success)" do
      facts = %(nx("true").\npie("false").\nwin_symbol("win", #{@win}).\n)
      result = exec.execute(target: "127.0.0.1:#{@port}", technique: "ret2func",
        facts: facts, binary: @bin, flag_regex: flag_re)
      expect(result[:executed]).to be(true)
      expect(result[:success]).to be(true), "builder delivery did not land the flag: #{result[:detail]}"
      expect(result[:reason]).to eq(:success)
      expect(result[:flag]).to match(/FLAG\{/)
      expect(result[:build][:variant]).to eq("default")
    end

    it "reports no_flag when the delivery does not yield the pattern" do
      facts = %(nx("true").\npie("false").\nwin_symbol("win", #{@win}).\n)
      result = exec.execute(target: "127.0.0.1:#{@port}", technique: "ret2func",
        facts: facts, binary: @bin, flag_regex: 'NOPE\{[^}]+\}')
      expect(result[:executed]).to be(true)
      expect(result[:success]).to be(false)
      expect(result[:reason]).to eq(:no_flag)
    end

    it "refuses constraint_violated BEFORE the wire (nul_free on a NUL-bearing ret)" do
      facts = %(nx("true").\npie("false").\nwin_symbol("win", #{@win}).\n)
      # the win address high bytes are 0x00: a nul_free channel would
      # truncate the overwrite - refuse before delivering
      result = exec.execute(target: "127.0.0.1:#{@port}", technique: "ret2func",
        facts: facts, binary: @bin, flag_regex: flag_re,
        build_constraints: {"nul_free" => {"because" => ['sink("strcpy")']}})
      expect(result[:executed]).to be(false)
      expect(result[:reason]).to eq(:constraint_violated)
      expect(result[:detail]).to include("nul_free")
    end

    it "reports missing_primitive when the facts lack the winning address" do
      result = exec.execute(target: "127.0.0.1:#{@port}", technique: "ret2func",
        facts: %(nx("true").\n), binary: @bin, flag_regex: flag_re)
      expect(result[:executed]).to be(false)
      expect(result[:reason]).to eq(:missing_primitive)
      expect(result[:detail]).to include("win_symbol")
    end
  end

  describe "single-connection leak -> compute -> strike (PIE)" do
    before do
      @bin = VulnServer.pie_leak
      @vuln_off = VulnServer.sym_offset(@bin, "vuln")
      @win_off = VulnServer.sym_offset(@bin, "win")
      @server, @port, @th = VulnServer.serve(@bin)
    end

    after { VulnServer.stop(@server, @th) }

    it "anchors the base from the leak and the sym_addr facts, then strikes the SAME connection" do
      facts = %(pie("true").\nsym_addr("vuln", #{@vuln_off}).\nsym_addr("win", #{@win_off}).\n)
      # the strike layout references leak:win; the service volunteers
      # vuln()@runtime, the facts give both symbols' static offsets,
      # the executor computes win = base + off_win - no per-target const
      strike = double(build: {"technique" => "pie_strike",
                              "layout" => [%w[padding measured_offset], %w[qword leak:win]]})
      result = exec.execute(target: "127.0.0.1:#{@port}", technique: "pie_strike",
        facts: facts, binary: @bin, packs: [strike], flag_regex: flag_re)
      expect(result[:success]).to be(true), "leak->strike did not land: #{result[:detail]}"
      expect(result[:reason]).to eq(:success)
      expect(result[:flag]).to match(/FLAG\{/)
    end

    it "reports base_unresolved when no fact anchors the volunteered leak" do
      # the service leaks vuln(), but no sym_addr names it: nothing to
      # anchor a base against -> base_unresolved (a typed observation)
      facts = %(pie("true").\nsym_addr("win", #{@win_off}).\n)
      strike = double(build: {"technique" => "pie_strike",
                              "layout" => [%w[padding measured_offset], %w[qword leak:win]]})
      result = exec.execute(target: "127.0.0.1:#{@port}", technique: "pie_strike",
        facts: facts, binary: @bin, packs: [strike], flag_regex: flag_re)
      expect(result[:executed]).to be(false)
      expect(result[:reason]).to eq(:base_unresolved)
    end
  end

  it "resolves to the builder executor from the CLI kind" do
    expect(Lictor::Executor.resolve(:builder)).to be_a(described_class)
  end
end
