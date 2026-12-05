# frozen_string_literal: true

require "lictor"

# A typed failure is an observation the learning loop consumes, not a
# black box. The reason classifies WHY a builder-delivered attempt did
# not reach the flag.
RSpec.describe Lictor::Observation do
  it "classifies a missing-offset build error as base_unresolved" do
    expect(described_class.classify_build_error("no measured offset - static analysis found none"))
      .to eq(:base_unresolved)
  end

  it "classifies a constraint refusal as constraint_violated" do
    expect(described_class.classify_build_error("build constraint nul_free violated by the declared payload"))
      .to eq(:constraint_violated)
  end

  it "classifies a missing fact/gadget as missing_primitive" do
    expect(described_class.classify_build_error("no win_symbol fact - the winning function's address is unknown"))
      .to eq(:missing_primitive)
    expect(described_class.classify_build_error("no pop_rdi_ret gadget in the facts"))
      .to eq(:missing_primitive)
  end

  it "records a structured observation and rejects an unknown reason" do
    obs = described_class.record(technique: "ret2libc", reason: :no_flag, detail: "no match")
    expect(obs).to eq({technique: "ret2libc", reason: :no_flag, detail: "no match"})
    expect { described_class.record(technique: "x", reason: :bogus) }.to raise_error(ArgumentError)
  end

  it "proposes the (future) augure fact atom for a target-level observation" do
    expect(described_class.proposed_atom(technique: "ret2libc", reason: :missing_primitive))
      .to eq('observed_outcome("ret2libc", "missing_primitive").')
  end
end
