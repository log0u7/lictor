# frozen_string_literal: true

require "lictor"

# base/offset arithmetic over ONE process image, driven by facts: a
# leaked RUNTIME address and the SAME symbol's STATIC offset give the
# module base; every other symbol resolves at base + its static offset.
RSpec.describe Lictor::AddressSpace do
  it "anchors the base from a leak and the symbol's static offset" do
    # leak vuln@0x5555_5555_5189, static sym_addr(vuln)=0x1189 => base
    space = described_class.anchor(name: "vuln", runtime: 0x0000555555555189, static_off: 0x1189)
    expect(space.base).to eq(0x0000555555554000)
    # win at static 0x1176 resolves at base + 0x1176 (same module)
    expect(space.at(0x1176)).to eq(0x0000555555555176)
  end

  it "refuses a negative base (the leak is below the static offset)" do
    expect { described_class.anchor(name: "x", runtime: 0x100, static_off: 0x200) }
      .to raise_error(Lictor::AddressSpaceError, /negative base/)
  end
end
