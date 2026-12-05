# frozen_string_literal: true

require "lictor"
require "tmpdir"
require "yaml"

# Lictor::PackDraft is the most safety-critical part of the feedback loop:
# a bad draft must never reach augure. All inputs here are synthetic.
RSpec.describe Lictor::PackDraft do
  let(:staging) { Dir.mktmpdir }

  # No built-in technique applies: hardened binary, nothing exploitable
  # beyond the stack overflow itself.
  let(:uncovered_facts) do
    "vuln(\"sof\").\nsink(\"gets\").\nnx(\"true\").\npie(\"true\").\n" \
      "canary(\"true\").\nrelro(\"full\").\n"
  end

  # A built-in (ret2plt) applies to this shape.
  let(:covered_facts) do
    "vuln(\"sof\").\nnx(\"true\").\npie(\"false\").\ncanary(\"false\").\n" \
      "relro(\"partial\").\nplt(\"system\").\n"
  end

  let(:measurements) { {sink: "gets", offset: 40, offset_source: "cyclic", run_id: "run-1"} }

  def draft(facts: uncovered_facts, measurements: self.measurements)
    described_class.draft(facts: facts, measurements: measurements, staging_dir: staging)
  end

  it "sanity: the fixtures are what the examples assume" do
    expect(Augure::Pipeline.analyze(facts: covered_facts, plan: false)[:applicable]).not_to be_empty
    expect(Augure::Pipeline.analyze(facts: uncovered_facts, plan: false)[:applicable]).to be_empty
  end

  it "returns nil and writes nothing when a built-in technique already covers it" do
    expect(draft(facts: covered_facts)).to be_nil
    expect(Dir.children(staging)).to be_empty
  end

  it "raises DraftError when nothing applies and no sink was measured" do
    expect { draft(measurements: {offset: 40}) }
      .to raise_error(Lictor::PackDraft::DraftError, /sink/)
    expect(Dir.children(staging)).to be_empty
  end

  it "writes an honest, valid draft to staging only" do
    result = draft

    expect(result[:status]).to eq("valid")
    expect(result[:technique]).to eq("autodraft_gets")
    expect(result[:path]).to eq(File.join(staging, "autodraft_gets.yml"))
    expect(Dir.children(staging)).to eq(["autodraft_gets.yml"])

    pack = YAML.safe_load_file(result[:path])
    expect(pack["technique"]).to eq("autodraft_gets")
    expect(pack["author"]).to match(/operator review required/)
    expect(pack["source"]).to include("run-1")
    expect(pack["rules"].first["conditions"])
      .to eq([%w[fact vuln sof], %w[fact sink gets]])
    expect(pack["kb"].first["description"]).to include("gets", "40", "cyclic")
    expect(pack["kb"].first["success_rate"]).to be_between(0, 1).exclusive
    expect(pack["priors"]).to all(be_a(Integer))
    expect(pack["build"]["layout"]).to eq([%w[padding measured_offset]])
  end

  it "never installs: the shipped pack directories are untouched" do
    augure_packs = File.expand_path("packs", Gem.loaded_specs["augure"]&.full_gem_path || "../augure")
    lictor_packs = File.expand_path("../packs", __dir__)
    watched = [augure_packs, lictor_packs].select { |d| Dir.exist?(d) }
    before = watched.to_h { |d| [d, Dir.children(d).sort] }

    result = draft

    expect(File.dirname(result[:path])).to eq(staging)
    watched.each do |d|
      expect(Dir.children(d).sort).to eq(before[d])
      expect(Dir.children(d)).not_to include("autodraft_gets.yml")
    end
  end

  # Boundary exercised: the corpus guard itself (the armor's last wall).
  # A pre-placed staged pack that takes the top-1 of a frozen corpus target
  # makes the loaded set move a documented verdict, so
  # Augure::PackLoader.corpus_guard raises PackError ("move the verdict").
  # The pre-placed pack is well formed, so the refusal comes from the guard
  # and not from the loader's schema checks.
  it "refuses when the staged packs would move a frozen corpus verdict, and keeps the draft on disk" do
    mover = {
      "technique" => "synthetic_mover", "author" => "spec", "source" => "spec",
      "rules" => [{"id" => "app_synthetic_mover", "head" => %w[applicable synthetic_mover],
                   "conditions" => [%w[fact vuln sof]]}],
      "kb" => [{"id" => "synthetic_mover_001", "technique" => "synthetic_mover",
                "description" => "synthetic", "chain" => ["a"], "unlocks" => [],
                "success_rate" => 0.99}],
      "mcts" => {"requires" => [], "provides" => [], "terminal" => true, "success" => 0.99},
      "priors" => [500, 1],
      "build" => {"technique" => "synthetic_mover", "arch" => "any",
                  "layout" => [%w[padding measured_offset]]}
    }
    File.write(File.join(staging, "synthetic_mover.yml"), YAML.dump(mover))

    result = draft

    expect(result[:status]).to start_with("refused: corpus guard")
    expect(result[:status]).to include("move the verdict")
    expect(File.exist?(result[:path])).to be(true) # the operator decides
    expect(File.exist?(File.join(staging, "synthetic_mover.yml"))).to be(true)
  end

  # Boundary exercised: the pack loader's schema validation. Without a
  # measured offset (and no win/nx facts) the drafted build layout is
  # empty, which Augure's pack schema rejects ("layout must be a non-empty
  # array"): the draft is honest but not buildable, so it is refused and
  # left in place rather than deleted or installed.
  it "refuses a draft with no measured offset (empty layout) and leaves it on disk" do
    result = draft(measurements: {sink: "gets"})

    expect(result[:status]).to start_with("refused:")
    expect(result[:status]).to match(/layout/)
    expect(File.exist?(result[:path])).to be(true)
  end

  # Boundary exercised: the armor must never leak a raw exception. A staged
  # file that is not loadable YAML makes the loader raise outside PackError.
  [
    ["unparseable YAML", "::: not [yaml"],
    ["a Ruby object tag", "--- !ruby/object:Object {}\n"],
    ["a Symbol", "--- :sym\n"]
  ].each do |label, body|
    it "refuses (does not raise) when a staged file is #{label}, and keeps the draft on disk" do
      File.write(File.join(staging, "broken.yml"), body)

      result = nil
      expect { result = draft }.not_to raise_error

      expect(result[:status]).to start_with("refused:")
      expect(File.exist?(result[:path])).to be(true)
    end
  end

  it "rejects a sink with a path separator before writing anything" do
    outside = Dir.mktmpdir
    nested = File.join(staging, "sub")
    Dir.mkdir(nested)
    expect {
      described_class.draft(facts: uncovered_facts, staging_dir: nested,
        measurements: measurements.merge(sink: "x/../../#{File.basename(outside)}/y"))
    }.to raise_error(Lictor::PackDraft::DraftError, /sink/)
    expect(Dir.children(nested)).to be_empty
    expect(Dir.children(outside)).to be_empty
    expect(Dir.children(staging)).to eq(["sub"])
  ensure
    FileUtils.rm_rf(outside)
  end
end
