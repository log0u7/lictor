# frozen_string_literal: true

# Replayable example: the `callme` synthetic family, end to end.
# bundle exec ruby examples/callme.rb
require_relative "replay_support"

exit(Replay.run("callme") ? 0 : 1)
