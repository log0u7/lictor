# frozen_string_literal: true

# Replayable example: the `srop_pie_leak` synthetic family, end to end.
# bundle exec ruby examples/srop_pie_leak.rb
require_relative "replay_support"

exit(Replay.run("srop_pie_leak") ? 0 : 1)
