# frozen_string_literal: true

# Replayable example: the `ret2win` synthetic family, end to end.
# bundle exec ruby examples/ret2win.rb
require_relative "replay_support"

exit(Replay.run("ret2win") ? 0 : 1)
