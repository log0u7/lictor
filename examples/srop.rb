# frozen_string_literal: true

# Replayable example: the `srop` synthetic family, end to end.
# bundle exec ruby examples/srop.rb
require_relative "replay_support"

exit(Replay.run("srop") ? 0 : 1)
