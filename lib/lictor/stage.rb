# frozen_string_literal: true

require_relative "tube"
require_relative "harvest"

module Lictor
  class StageError < StandardError; end

  # A scripted conversation over ONE Tube. The whole point: a value a
  # service leaks and the strike that consumes it must ride the SAME
  # process image - one ASLR, one libc base. Harvest re-parses across
  # separate connections (a fresh ASLR every time), so a leak gathered
  # there is already stale when the strike lands. A Stage keeps the
  # connection open between the leak and the strike: send, recv, parse,
  # compute, send again, all on the same socket.
  #
  # The transport is the Tube (ADR lictor 0001); the Stage adds only the
  # send/recv/parse grammar on top of it. The leaks it gathers are
  # named (Harvest.parse_banner, shared with the banner reader) and
  # observed live.
  class Stage
    attr_reader :leaks, :transcript

    def initialize(tube)
      @tube = tube
      @leaks = {}
      @transcript = +""
    end

    def self.tcp(host, port, timeout: 5)
      new(Tube.tcp(host, port, timeout: timeout))
    end

    # Read whatever the service says (the greeting, a prompt, a leak
    # line). Recorded in the transcript for the trail.
    def recv(limit: 4096)
      chunk = @tube.read_bytes(limit: limit)
      @transcript << chunk
      chunk
    end

    def send(bytes)
      @tube.write(bytes.b)
      self
    end

    def sendline(bytes)
      @tube.write(bytes.b + "\n")
      self
    end

    # The leak round: send the leak trigger (nil = just read what the
    # service volunteers), read the answer, parse its hex into named
    # leaked addresses. Merges them into @leaks (observed live) and
    # returns {answer:, leaks:}. The strike derives its targets from
    # these.
    def leak!(payload: nil, limit: 4096)
      @tube.write(payload.b) if payload
      answer = @tube.read_bytes(limit: limit)
      @transcript << answer
      found = Harvest.parse_banner(answer)
      raise StageError, "the leak round answered nothing readable (no hex address)" if found.empty?

      @leaks.merge!(found)
      {answer: answer, leaks: found}
    end

    # Deliver the strike and read the result (the flag region).
    def strike!(payload:, limit: 4096)
      @tube.write(payload.b)
      answer = @tube.read_bytes(limit: limit)
      @transcript << answer
      answer
    end

    def reset? = @tube.reset?

    def close = @tube.close
  end
end
