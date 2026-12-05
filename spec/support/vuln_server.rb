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
        rescue StandardError
          nil
        ensure
          begin
            sock.close
          rescue StandardError
            nil
          end
        end
      end
    end
    [server, port, thread]
  end

  def stop(server, thread)
    server.close
  rescue StandardError
    nil
  ensure
    thread&.kill
  end
end
