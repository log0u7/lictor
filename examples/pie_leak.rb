# frozen_string_literal: true

# Replayable example: the `pie_leak` synthetic family, end to end.
# bundle exec ruby examples/pie_leak.rb
require_relative "replay_support"

exit(Replay.run("pie_leak") ? 0 : 1)
