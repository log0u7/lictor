# frozen_string_literal: true

module Lictor
  class SropFrameError < StandardError; end

  # A sigreturn frame, forged from register VALUES. SROP needs no ROP
  # chain of pops: one `mov rax, 15 ; syscall` gadget (the sigreturn
  # gadget - fact gadget("sigreturn") / sym_addr / a +offset tail) reads
  # a whole register set off the stack. The frame is the data that
  # gadget consumes; this module packs it.
  #
  # Driven by facts, never a target menu: the caller supplies the
  # register values it computed (rip = a syscall or a leaked function,
  # rsp = a known writable region, rdi/rsi/rdx = the call arguments) and
  # gets the bytes. The x86-64 rt_sigframe ucontext layout is fixed
  # (asm/sigcontext.h): each field is one qword at a known index.
  module SropFrame
    # field => qword index from the frame base (the stack rsp points at
    # when the kernel restores). asm/sigcontext.h / pwntools SigreturnFrame.
    INDEX = {
      uc_flags: 0, uc: 1, ss_sp: 2, ss_flags: 3, ss_size: 4,
      r8: 5, r9: 6, r10: 7, r11: 8, r12: 9, r13: 10, r14: 11, r15: 12,
      rdi: 13, rsi: 14, rbp: 15, rbx: 16, rdx: 17, rax: 18, rcx: 19,
      rsp: 20, rip: 21, eflags: 22, csgsfs: 23, err: 24, trapno: 25,
      oldmask: 26, cr2: 27, fpstate: 28, reserved: 29, sigmask: 30
    }.freeze

    SIZE = 31 # qwords (248 bytes)

    # cs=0x33 is the 64-bit user code segment: the restored context must
    # stay in long mode or the iret faults.
    CS_LONG_MODE = 0x33

    module_function

    # @param regs [Hash{Symbol=>Integer}] register values to restore
    #   (rip is required: the frame with no rip returns nowhere)
    # @return [String] 248 bytes, the forged frame
    def forge(**regs)
      raise SropFrameError, "a sigreturn frame needs an rip (the register set returns nowhere otherwise)" unless regs[:rip]

      slots = Array.new(SIZE, 0)
      slots[INDEX[:csgsfs]] = CS_LONG_MODE
      regs.each do |name, value|
        i = INDEX[name]
        raise SropFrameError, "unknown sigframe register #{name.inspect}" unless i

        slots[i] = value & 0xffffffffffffffff
      end
      Bytes.words(slots)
    end
  end
end
