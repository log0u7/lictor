# frozen_string_literal: true

require "lictor"

# Lictor::Bytes routes word packing through ronin-support's
# Binary::Template; the bytes MUST equal the hand-rolled Array#pack.
RSpec.describe Lictor::Bytes do
  {"Q<" => 0x1122334455667788, "L<" => 0x11223344, "S<" => 0x1122}.each do |fmt, v|
    it "word(#{fmt}) is byte-identical to Array#pack" do
      expect(described_class.word(v, fmt)).to eq([v].pack(fmt))
      expect(described_class.word(v, fmt).encoding).to eq(Encoding::BINARY)
    end
  end

  it "truncates/wraps exactly like pack on overflow and negatives" do
    expect(described_class.word(-1, "Q<")).to eq([-1].pack("Q<"))
    expect(described_class.word(0x1ffff, "S<")).to eq([0x1ffff].pack("S<"))
  end

  it "words packs a list of qwords" do
    expect(described_class.words([1, 2, 3])).to eq([1, 2, 3].pack("Q<*"))
  end

  it "rejects an unknown width" do
    expect { described_class.word(1, "N") }.to raise_error(ArgumentError)
  end
end
