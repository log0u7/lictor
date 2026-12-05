# frozen_string_literal: true

require "lictor"
require "open3"
require_relative "../tools/delivery_rate"

# The replayable examples (examples/*.rb) must keep running end to end
# against the synthetic services: they cannot rot.
RSpec.describe "examples/" do
  root = File.expand_path("..", __dir__)
  families = DeliveryRate.families.map(&:name)

  it "has one example per built family, indexed in the README" do
    readme = File.read(File.join(root, "examples/README.md"))
    families.each do |name|
      expect(File.file?(File.join(root, "examples/#{name}.rb"))).to be(true), "missing examples/#{name}.rb"
      expect(readme).to include("[#{name}.rb](#{name}.rb)")
    end
    scripts = Dir.glob(File.join(root, "examples/*.rb")).map { |f| File.basename(f, ".rb") } - ["replay_support"]
    expect(scripts.sort).to eq(families.sort)
  end

  it "says in the README that the targets are synthetic and in-sample" do
    readme = File.read(File.join(root, "examples/README.md"))
    expect(readme).to match(/synthetic and in-sample/)
  end

  families.each do |name|
    it "replays #{name}: facts -> decision -> build -> delivery -> flag" do
      out, err, status = Open3.capture3(RbConfig.ruby, File.join(root, "examples/#{name}.rb"), chdir: root)
      expect(status).to be_success, "#{out}\n#{err}"
      expect(out).to include("-- 1. facts in", "-- 2. Augure's decision", "-- 4. payload built", "OK: flag read back")
      expect(out).to match(/FLAG\{synthetic_[a-z_]+\}/)
    end
  end
end
