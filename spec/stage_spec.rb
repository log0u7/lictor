# frozen_string_literal: true

require "lictor"
require "socket"

# A scripted conversation over ONE Tube: leak then strike on the SAME
# connection (one ASLR). The transport is the Tube (ADR lictor 0001).
RSpec.describe Lictor::Stage do
  # a server that greets, echoes one line back, then closes
  def echo_server(greeting)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    th = Thread.new do
      cli = server.accept
      cli.write(greeting)
      line = cli.gets
      cli.write("got:#{line}")
      cli.close
    rescue
      nil
    end
    [server, port, th]
  end

  it "recv reads the greeting and parses volunteered leaks on one connection" do
    server, port, th = echo_server("vuln() at 0x5555deadb000\n")
    stage = described_class.tcp("127.0.0.1", port)
    leak = stage.leak!
    stage.close
    th.join(2)
    server.close
    expect(leak[:leaks]["vuln"]).to eq(0x5555deadb000)
    expect(stage.leaks["vuln"]).to eq(0x5555deadb000)
  end

  it "keeps the leak and the strike on the same socket" do
    server, port, th = echo_server("leak 0x401000\n")
    stage = described_class.tcp("127.0.0.1", port)
    stage.recv
    answer = stage.strike!(payload: "PING\n")
    stage.close
    th.join(2)
    server.close
    expect(answer).to include("got:PING")
    expect(stage.transcript).to include("0x401000")
  end

  it "raises when the leak round answers no address" do
    server, port, th = echo_server("no address here\n")
    stage = described_class.tcp("127.0.0.1", port)
    expect { stage.leak! }.to raise_error(Lictor::StageError, /nothing readable/)
    stage.close
    th.join(2)
    server.close
  end
end
