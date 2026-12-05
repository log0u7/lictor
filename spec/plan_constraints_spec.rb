# frozen_string_literal: true

require "lictor"

RSpec.describe "Lictor::Handoff.plan constraints" do
  it "prints the selected technique's candidate constraints, not the legacy hash" do
    facts = %(nx("true").\npie("false").\nwin_symbol("win", 4198400).\n)
    plan = Lictor::Handoff.plan(facts: facts)
    expect(plan).not_to have_key(:build_constraints)
    expect(plan[:constraints]).to be_an(Array)
  end
end
