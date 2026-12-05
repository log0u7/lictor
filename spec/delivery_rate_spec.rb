# frozen_string_literal: true

require "lictor"
require_relative "../tools/delivery_rate"

# The committed report (docs/delivery-rate.md) must be what the harness
# measures NOW: it cannot drift from reality, and an unbuilt family cannot
# be quietly counted as a success. Synthetic, in-sample targets only.
RSpec.describe DeliveryRate do
  before(:all) { @rows = DeliveryRate.run }

  let(:rows) { @rows }
  let(:committed) { File.read(DeliveryRate::REPORT) }

  it "matches the committed docs/delivery-rate.md exactly (regenerate with --write)" do
    expect(DeliveryRate.render(rows)).to eq(committed)
  end

  it "builds and delivers every wired synthetic family (flag printed by the service)" do
    expect(rows.map { |r| r[:name] }).to eq(%w[ret2win pie_leak callme ret2csu srop srop_pie_leak])
    rows.each do |r|
      expect(r[:built]).to eq(r[:trials]), "#{r[:name]} build: #{r[:failures]}"
      expect(r[:delivered]).to eq(r[:trials]), "#{r[:name]} delivery: #{r[:failures]}"
    end
  end

  it "states plainly that the targets are synthetic and in-sample, not an accuracy estimate" do
    expect(committed).to match(/synthetic/i)
    expect(committed).to match(/in-sample/i)
    expect(committed).to match(/not an accuracy\s+estimate/i)
  end

  it "reports unwired families as not built and never counts them in the rates" do
    built_techniques = rows.map { |r| r[:technique] }
    expect(DeliveryRate::NOT_BUILT & built_techniques).to be_empty
    expect(committed).to include("## Not built")
    DeliveryRate::NOT_BUILT.each { |t| expect(committed).to include("`#{t}`") }
    expect(committed).to include("#{rows.sum { |r| r[:trials] }}/#{rows.sum { |r| r[:trials] }}")
  end

  it "a failed delivery is a failure, not a success (wrong flag literal)" do
    fam = DeliveryRate.families.find { |f| f.name == "ret2win" }
    wrong = fam.dup
    wrong.flag = "FLAG{synthetic_other}"
    row = DeliveryRate.measure(wrong, 1)
    expect(row[:built]).to eq(1)
    expect(row[:delivered]).to eq(0)
  end
end
