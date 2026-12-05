# frozen_string_literal: true

require "ronin/support/binary/template"

module Lictor
  # Endian-aware word packing for the builder, delegated to
  # ronin-support's Binary::Template (a maintained library, not a
  # hand-rolled pack table). Only the framework's BINARY helpers are used
  # here; the opt-in ronin execution oracle is a different thing.
  # The produced bytes are identical to Array#pack with the same format.
  module Bytes
    TYPES = {"Q<" => :uint64_le, "L<" => :uint32_le, "S<" => :uint16_le}.freeze
    TEMPLATES = TYPES.transform_values { |t| Ronin::Support::Binary::Template.new([t]) }.freeze

    module_function

    # @param value [Integer]
    # @param fmt [String] "Q<" (qword), "L<" (dword) or "S<" (word)
    # @return [String] binary little-endian bytes
    def word(value, fmt = "Q<")
      tpl = TEMPLATES[fmt] or raise ArgumentError, "unsupported word format #{fmt.inspect}"
      tpl.pack(value).b
    end

    # A run of qwords (a sigreturn frame's slots).
    def words(values)
      Ronin::Support::Binary::Template.new([:uint64_le] * values.size).pack(*values).b
    end
  end
end
