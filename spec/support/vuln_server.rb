# frozen_string_literal: true

require "open3"
require "socket"
require "tmpdir"

# A SYNTHETIC vulnerable service for the builder-delivered executor's
# end-to-end specs. It compiles a known-vulnerable C program (an
# undersized stack buffer, an overflowing read, a win() that prints a
# flag) and serves it over TCP: each connection forks a fresh process
# with stdin/stdout wired to the socket - the pwntools "remote" shape.
#
# Nothing here is an evaluation target: the source is inline, the "flag"
# is a literal the test writes itself (the anti-contamination policy -
# no held-out material, no real flag).
module VulnServer
  module_function

  # A non-PIE ret2win binary: write() greets, read() overflows small[16]
  # (the 256 immediate dwarfs the 16-byte room: the unbounded overflow),
  # win() prints the flag. read copies raw bytes (NUL included) and
  # returns on the delivered chunk - no newline needed.
  SRC_RET2WIN = <<~C
    #include <stdio.h>
    #include <unistd.h>
    void win(void){ write(1, "FLAG{synthetic_builder_win}\\n", 28); _exit(0); }
    void vuln(void){ char small[16]; read(0, small, 256); }
    int main(void){ write(1, "ready\\n", 6); vuln(); return 0; }
  C

  # A PIE binary that LEAKS its own &vuln ("vuln() at 0x..") before the
  # overflow: the single-connection leak->compute->strike target. The
  # strike derives win's runtime address from the leak and the binary's
  # static offsets (sym_addr) - one socket, one ASLR.
  SRC_PIE_LEAK = <<~C
    #include <stdio.h>
    #include <unistd.h>
    void win(void){ write(1, "FLAG{synthetic_pie_win}\\n", 24); _exit(0); }
    void vuln(void){ char small[16]; read(0, small, 256); }
    int main(void){
      setvbuf(stdout, 0, _IONBF, 0);
      printf("vuln() at %p\\n", (void*)&vuln);
      vuln();
      return 0;
    }
  C

  def compile(source, flags)
    dir = Dir.mktmpdir("lictor_vuln")
    src = File.join(dir, "vuln.c")
    File.write(src, source)
    bin = File.join(dir, "vuln")
    _out, err, status = Open3.capture3("gcc", src, "-o", bin, "-fno-stack-protector", "-O0", *flags)
    raise "build failed: #{err}" unless status.success?

    bin
  end

  def ret2win = compile(SRC_RET2WIN, ["-no-pie"])

  def pie_leak = compile(SRC_PIE_LEAK, ["-pie", "-fPIE"])

  # ---- the fact-driven families (callme / ret2csu / srop) ----------
  # Synthetic services whose gadgets are hand-placed in the SOURCE (inline
  # asm, global symbols): the spec reads their addresses with nm and hands
  # them to the builder as gadget/sym_addr FACTS - exactly what the
  # profiler would measure. The "magic" arguments are literals invented
  # here; nothing is an evaluation target.

  # Three stage functions that must be called in order with the right
  # 64-bit arguments (the callme shape); the third prints the flag. The
  # pop gadgets are real x86-64 pops placed by the source.
  SRC_CALLME = <<~C
    #include <unistd.h>
    static int ok1, ok2;
    #define A 0x1111aaaa1111aaaaUL
    #define B 0x2222bbbb2222bbbbUL
    #define C 0x3333cccc3333ccccUL
    void stage_one(unsigned long a, unsigned long b, unsigned long c){ if(a==A&&b==B&&c==C) ok1=1; }
    void stage_two(unsigned long a, unsigned long b, unsigned long c){ if(ok1&&a==A&&b==B&&c==C) ok2=1; }
    void stage_three(unsigned long a, unsigned long b, unsigned long c){
      if(ok1&&ok2&&a==A&&b==B&&c==C){ write(1, "FLAG{synthetic_callme}\\n", 23); _exit(0); }
    }
    __asm__(".text\\n.globl g_pop_rdi\\ng_pop_rdi: pop %rdi\\n ret\\n"
            ".globl g_pop_rsi_r15\\ng_pop_rsi_r15: pop %rsi\\n pop %r15\\n ret\\n"
            ".globl g_pop_rdx\\ng_pop_rdx: pop %rdx\\n ret\\n");
    void vuln(void){ char small[16]; read(0, small, 512); }
    int main(void){ write(1, "ready\\n", 6); vuln(); return 0; }
  C

  # The csu universal-gadget shape: a popper (rbx,rbp,r12..r15) then a mov
  # block (rdx=r15, rsi=r14, edi=r13d, call *(r12+rbx*8)). The target is
  # reached THROUGH a function-pointer cell (fnptr), as the real csu does.
  SRC_CSU = <<~C
    #include <unistd.h>
    void csu_target(unsigned int a, unsigned long b, unsigned long c){
      if(a==0x12345678u && b==0x4444dddd4444ddddUL && c==0x5555eeee5555eeeeUL){
        write(1, "FLAG{synthetic_csu}\\n", 20); _exit(0);
      }
    }
    unsigned long fnptr = (unsigned long)csu_target;
    __asm__(".text\\n.globl csu_popper\\ncsu_popper: pop %rbx\\n pop %rbp\\n pop %r12\\n pop %r13\\n pop %r14\\n pop %r15\\n ret\\n"
            ".globl csu_mov\\ncsu_mov: mov %r15,%rdx\\n mov %r14,%rsi\\n mov %r13d,%edi\\n call *(%r12,%rbx,8)\\n"
            " add $1,%rbx\\n cmp %rbx,%rbp\\n jne csu_mov\\n add $8,%rsp\\n"
            " pop %rbx\\n pop %rbp\\n pop %r12\\n pop %r13\\n pop %r14\\n pop %r15\\n ret\\n");
    void vuln(void){ char small[16]; read(0, small, 512); }
    int main(void){ write(1, "ready\\n", 6); vuln(); return 0; }
  C

  # SROP: a `mov $15,%rax; syscall` (sigreturn) gadget and a `syscall; ret`
  # gadget. The forged frame turns the overflow into write(1, flagstr, n).
  # -DLEAK adds the volunteered &vuln line (the PIE leak->compute->strike).
  SRC_SROP = <<~C
    #include <stdio.h>
    #include <unistd.h>
    const char flagstr[] = "FLAG{synthetic_srop}\\n";
    __asm__(".text\\n.globl g_sigret\\ng_sigret: mov $15,%rax\\n syscall\\n ret\\n"
            ".globl g_syscall\\ng_syscall: syscall\\n ret\\n");
    char scratch[512];
    void vuln(void){ char small[16]; read(0, small, 512); }
    int main(void){
    #ifdef LEAK
      setvbuf(stdout, 0, _IONBF, 0);
      printf("vuln() at %p\\n", (void*)&vuln);
    #else
      write(1, "ready\\n", 6);
    #endif
      vuln();
      return 0;
    }
  C

  def callme = compile(SRC_CALLME, ["-no-pie"])

  def ret2csu = compile(SRC_CSU, ["-no-pie"])

  def srop = compile(SRC_SROP, ["-no-pie"])

  def srop_pie_leak = compile(SRC_SROP, ["-pie", "-fPIE", "-DLEAK"])

  # The static (module) offset of a symbol, straight from the symbol
  # table (nm). For a non-PIE binary this is the absolute address; for a
  # PIE one it is the base-relative offset (the sym_addr fact).
  def sym_offset(bin, name)
    out, _err, _st = Open3.capture3("nm", bin)
    line = out.lines.map(&:strip).find do |l|
      parts = l.split(/\s+/)
      parts.size == 3 && parts.last == name && parts[0] =~ /\A[0-9a-fA-F]+\z/
    end
    raise "symbol #{name} not found in #{bin}" unless line

    Integer(line.split(/\s+/)[0], 16)
  end

  # Serve the binary over TCP; returns [server, port, thread]. Each
  # accept forks a fresh process (fresh image per connection).
  def serve(bin)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    thread = Thread.new do
      loop do
        client =
          begin
            server.accept
          rescue IOError, Errno::EBADF
            break
          end
        Thread.new(client) do |sock|
          pid = Process.spawn(bin, in: sock, out: sock, err: File::NULL)
          Process.wait(pid)
        rescue
          nil
        ensure
          begin
            sock.close
          rescue
            nil
          end
        end
      end
    end
    [server, port, thread]
  end

  def stop(server, thread)
    server.close
  rescue
    nil
  ensure
    thread&.kill
  end
end
