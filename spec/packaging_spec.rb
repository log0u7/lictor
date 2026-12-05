# frozen_string_literal: true

require "lictor"
require "open3"
require "tmpdir"
require "rubygems/package"

# F1: the gem is release-ready (clean build, honest metadata, ships the
# runtime payload and nothing else) and its executable loads.
RSpec.describe "packaging" do
  root = File.expand_path("..", __dir__)
  gemspec = Gem::Specification.load(File.join(root, "lictor.gemspec"))

  it "has one version source (Lictor::VERSION) and a changelog entry for it" do
    expect(gemspec.version.to_s).to eq(Lictor::VERSION)
    expect(File.read(File.join(root, "CHANGELOG.md"))).to include("## [#{Lictor::VERSION}]")
  end

  it "carries the release metadata" do
    expect(gemspec.license).to eq("MIT")
    expect(gemspec.required_ruby_version.to_s).to eq(">= 3.4")
    %w[source_code_uri changelog_uri bug_tracker_uri].each { |k| expect(gemspec.metadata[k]).to start_with("https://") }
    expect(gemspec.metadata["rubygems_mfa_required"]).to eq("true")
  end

  it "declares the runtime dependencies, bounded" do
    deps = gemspec.runtime_dependencies.to_h { |d| [d.name, d.requirement.to_s] }
    expect(deps).to include("ronin-support", "augure", "augure-profiler", "ruby-nmap")
    expect(deps["ronin-support"]).to include("~> 1.1")
    expect(gemspec.runtime_dependencies.map(&:requirement).map(&:to_s)).not_to include(">= 0")
    gemspec.runtime_dependencies.each { |d| expect(d.requirement.to_s).to include("~>") }
  end

  it "ships lib, its data and the executable, but no specs, tools, lab or run artifacts" do
    files = gemspec.files
    expect(files).to include("bin/lictor", "lib/lictor.rb", "lib/config/build_layouts.yml",
      "lib/lictor/templates/scaffold_exploit.rb.erb", "LICENSE", "README.md")
    expect(files.grep(%r{\A(spec|tools|lab|examples|mcp_server|docs/art)/})).to be_empty
    expect(files.grep(/\.(bin|jsonl|json)\z|Gemfile|\.gem\z/)).to be_empty
    expect(files.all? { |f| File.file?(File.join(root, f)) }).to be(true)
  end

  it "builds with no warnings" do
    Dir.mktmpdir do |dir|
      out, status = Open3.capture2e("gem", "build", File.join(root, "lictor.gemspec"), "--output", File.join(dir, "l.gem"), chdir: root)
      expect(status).to be_success, out
      expect(out).not_to match(/WARNING/i)
    end
  end
end

# The executable loads and answers without crashing.
RSpec.describe "bin/lictor smoke" do
  exe = File.expand_path("../bin/lictor", __dir__)

  def run(*args, exe:)
    Dir.mktmpdir { |d| Open3.capture3(RbConfig.ruby, exe, *args, chdir: d) }
  end

  it "--help prints the usage and exits 0" do
    out, _err, st = run("--help", exe: exe)
    expect(st.exitstatus).to eq(0)
    expect(out).to include("Usage: lictor")
  end

  it "--version prints Lictor::VERSION" do
    out, _err, st = run("--version", exe: exe)
    expect(st.exitstatus).to eq(0)
    expect(out).to include(Lictor::VERSION)
  end

  it "with no argument prints the usage (non-zero) rather than crashing" do
    out, err, st = run(exe: exe)
    expect(st.exitstatus).to eq(1)
    expect(out + err).to include("Usage: lictor")
    expect(err).not_to match(/\.rb:\d+:in /)
  end
end
