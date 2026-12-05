# frozen_string_literal: true

require "lictor"

# A sigreturn frame forged from register VALUES (SROP): the data a
# `mov rax,15; syscall` gadget consumes to restore a whole register set.
# Driven by the values the caller computed from facts, never a menu.
RSpec.describe Lictor::SropFrame do
  it "forges a 248-byte frame with the registers at their fixed indices" do
    frame = described_class.forge(rip: 0x401234, rsp: 0x404000, rdi: 0x404500, rax: 59)
    expect(frame.bytesize).to eq(248)
    words = frame.unpack("Q<*")
    expect(words[described_class::INDEX[:rip]]).to eq(0x401234)
    expect(words[described_class::INDEX[:rsp]]).to eq(0x404000)
    expect(words[described_class::INDEX[:rdi]]).to eq(0x404500)
    expect(words[described_class::INDEX[:rax]]).to eq(59)
  end

  it "keeps cs in long mode (the restored context must not drop to 32-bit)" do
    words = described_class.forge(rip: 0x401234).unpack("Q<*")
    expect(words[described_class::INDEX[:csgsfs]]).to eq(described_class::CS_LONG_MODE)
  end

  it "refuses a frame with no rip (it would return nowhere)" do
    expect { described_class.forge(rdi: 1) }.to raise_error(Lictor::SropFrameError, /rip/)
  end

  it "refuses an unknown register name" do
    expect { described_class.forge(rip: 1, rxx: 2) }.to raise_error(Lictor::SropFrameError, /unknown/)
  end
end
