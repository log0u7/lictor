# frozen_string_literal: true

require "lictor"

# decision@2's constraint half: Lictor APPLIES the CONTRACT-constraints
# vocabulary (nul_free/badchars/alignment/width_fit/offset_arith/
# length_fit) on the concrete payload, keeping the honesty labels. No
# solver in the builder => arithmetic-only, never proven.
RSpec.describe Lictor::ConstraintCheck do
  it "passes a NUL-free concrete word, refuses one with a NUL lane" do
    ok = described_class.check(constraints: [{"kind" => "nul_free", "word" => 0x4011aa, "width" => 3}])
    expect(ok[:ok]).to be(true)
    expect(ok[:results].first[:status]).to eq("arithmetic-only")

    bad = described_class.check(constraints: [{"kind" => "nul_free", "word" => 0x401100, "width" => 2}])
    expect(bad[:ok]).to be(false)
    expect(bad[:blocking].first[:feasible]).to be(false)
  end

  it "never labels a fast-path verdict `proven` (no solver in the builder)" do
    r = described_class.check(constraints: [{"kind" => "nul_free", "word" => 0x4011aa, "width" => 1}])
    expect(r[:results].map { |x| x[:status] }).to all(eq("arithmetic-only"))
    expect(r[:results].map { |x| x[:status] }).not_to include("proven")
  end

  it "a symbolic value with no solver is unknown (feasible nil), never a silent pass" do
    r = described_class.check(constraints: [{"kind" => "width_fit", "value" => nil, "bytes" => 2}])
    res = r[:results].first
    expect(res[:status]).to eq("unknown")
    expect(res[:feasible]).to be_nil
    expect(r[:ok]).to be(true) # unknown does not block, but it is surfaced
    expect(r[:unknown]).not_to be_empty
  end

  it "badchars: refuses a word carrying a rejected byte" do
    r = described_class.check(constraints: [{"kind" => "badchars", "bytes" => [0x0a], "word" => 0x400a00, "width" => 2}])
    expect(r[:ok]).to be(false)
  end

  it "alignment: 16-aligned holds, misaligned is refuted by arithmetic" do
    expect(described_class.check(constraints: [{"kind" => "alignment", "addr" => 0x4010, "modulus" => 16}])[:ok]).to be(true)
    expect(described_class.check(constraints: [{"kind" => "alignment", "addr" => 0x4018, "modulus" => 16}])[:ok]).to be(false)
  end

  it "width_fit: a value over the byte budget is refused" do
    expect(described_class.check(constraints: [{"kind" => "width_fit", "value" => 0xABCD, "bytes" => 2}])[:ok]).to be(true)
    expect(described_class.check(constraints: [{"kind" => "width_fit", "value" => 0x1ABCD, "bytes" => 2}])[:ok]).to be(false)
  end

  it "offset_arith: a symbolic base is always satisfiable; base_align is the concrete gate" do
    expect(described_class.check(constraints: [{"kind" => "offset_arith", "target" => 0x7f0000, "k" => 0}])[:ok]).to be(true)
    expect(described_class.check(constraints: [{"kind" => "offset_arith", "target" => 0x7f1000, "k" => 0, "base_align" => 0x1000}])[:ok]).to be(true)
    expect(described_class.check(constraints: [{"kind" => "offset_arith", "target" => 0x7f1234, "k" => 0, "base_align" => 0x1000}])[:ok]).to be(false)
  end

  it "length_fit: pins a symbolic length from the built payload (context)" do
    c = [{"kind" => "length_fit", "length" => nil, "buffer" => 256}]
    expect(described_class.check(constraints: c, context: {length: 40})[:ok]).to be(true)
    expect(described_class.check(constraints: c, context: {length: 300})[:ok]).to be(false)
  end

  it "reads the chosen technique's constraints from decision[:candidates]" do
    decision = {candidates: [
      {technique: "got_overwrite", constraints: [{"kind" => "nul_free", "slot" => "ret", "width" => 8}]},
      {technique: "ret2func", constraints: [{"kind" => "alignment", "addr" => 0x4018, "modulus" => 16}]}
    ]}
    list = described_class.from_decision(decision, technique: "ret2func")
    expect(list.map { |c| c["kind"] }).to eq(["alignment"])
    expect(described_class.check(constraints: list)[:ok]).to be(false)
    nul = described_class.from_decision(decision, technique: "got_overwrite")
    expect(described_class.check(constraints: nul, context: {words: [0x401100]})[:ok]).to be(false)
  end

  it "accepts string keys and returns [] for an unknown technique or a missing surface" do
    decision = {"candidates" => [{"technique" => "ret2func", "constraints" => [{"kind" => "nul_free"}]}]}
    expect(described_class.from_decision(decision, technique: :ret2func).size).to eq(1)
    expect(described_class.from_decision(decision, technique: "nope")).to eq([])
    expect(described_class.from_decision({}, technique: "ret2func")).to eq([])
    expect(described_class.from_decision(nil, technique: "ret2func")).to eq([])
  end

  it "no longer consumes the legacy build_constraints hash" do
    decision = {build_constraints: {"nul_free" => {"because" => ['sink("strcpy")']}}}
    expect(described_class.from_decision(decision, technique: "ret2func")).to eq([])
  end
end
