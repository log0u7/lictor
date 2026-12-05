# frozen_string_literal: true

# Replayable example: the `ret2csu` synthetic family, end to end.
# bundle exec ruby examples/ret2csu.rb
require_relative "replay_support"

exit(Replay.run("ret2csu") ? 0 : 1)
