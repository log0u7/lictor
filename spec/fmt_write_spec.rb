# frozen_string_literal: true

require "lictor"

# The fmtstr %n WRITE engine: (addr, value) pairs -> a format string
# that lands those writes via %hhn. There is no static layout for a
# write (the removed `fmtstr_write` alias): it is GENERATED from the
# targets. Proof is by a printf simulator - no live target needed.
RSpec.describe Lictor::FmtWrite do
  # A minimal printf model: %Nc bumps the char count by N (or 1), a
  # literal byte bumps it by 1, and %K$hhn writes the low byte of the
  # running count to the address at stack arg K. The stack from
  # arg_index on is the format buffer's own 8-byte words (the classic
  # stack fmtstr): word w sits at arg_index + w.
  def simulate(parts, arg_index, pointer_bytes: 8, written: 0)
    fmt = parts[:format]
    buffer = (fmt + parts[:addresses]).b
    word = lambda do |k|
      slice = buffer[k * pointer_bytes, pointer_bytes].to_s
      slice = slice.ljust(pointer_bytes, "\x00")
      slice.unpack1((pointer_bytes == 8) ? "Q<" : "L<")
    end
    mem = {}
    count = written
    i = 0
    while i < fmt.bytesize
      if fmt.getbyte(i) == 0x25 # '%'
        j = i + 1
        num = +""
        while fmt[j] =~ /\d/
          num << fmt[j]
          j += 1
        end
        case fmt[j]
        when "c"
          count += (num.empty? ? 1 : num.to_i)
          i = j + 1
        when "$"
          raise "bad directive" unless fmt[j + 1, 3] == "hhn"

          argn = num.to_i
          addr = word.call(argn - arg_index)
          mem[addr] = count & 0xff
          i = j + 4
        else
          raise "unhandled %#{fmt[j]}"
        end
      else
        count += 1
        i += 1
      end
    end
    mem
  end

  it "lands a single-byte write" do
    arg = 6
    parts = described_class.generate_parts(writes: [[0xdeadbeef, 0x41, 1]], arg_index: arg)
    mem = simulate(parts, arg)
    expect(mem[0xdeadbeef]).to eq(0x41)
  end

  it "lands a multi-byte write, byte by byte, low to high" do
    arg = 6
    parts = described_class.generate_parts(writes: [[0x404000, 0x11223344, 4]], arg_index: arg)
    mem = simulate(parts, arg)
    expect(mem[0x404000]).to eq(0x44)
    expect(mem[0x404001]).to eq(0x33)
    expect(mem[0x404002]).to eq(0x22)
    expect(mem[0x404003]).to eq(0x11)
  end

  it "lands several independent writes in one format" do
    arg = 8
    parts = described_class.generate_parts(writes: [[0x404000, 0xAA, 1], [0x404008, 0xBB, 1]], arg_index: arg)
    mem = simulate(parts, arg)
    expect(mem[0x404000]).to eq(0xAA)
    expect(mem[0x404008]).to eq(0xBB)
  end

  it "produces a NUL-free format body (the addresses ride last)" do
    parts = described_class.generate_parts(writes: [[0x7fffffffe000, 0xc0, 1]], arg_index: 6)
    expect(parts[:format]).not_to include("\x00")
  end

  it "accounts for bytes already printed (the written prefix)" do
    arg = 6
    parts = described_class.generate_parts(writes: [[0x404000, 0x10, 1]], arg_index: arg, written: 5)
    mem = simulate(parts, arg, written: 5)
    expect(mem[0x404000]).to eq(0x10)
  end

  it "refuses an empty write set" do
    expect { described_class.generate(writes: [], arg_index: 6) }
      .to raise_error(Lictor::FmtWriteError, /no writes/)
  end
end
