# frozen_string_literal: true

require "yaml"

# Product-integrity guards for Lictor as an expert system. What they
# protect is what Lictor IS and ships - NOT LLM train/test hygiene,
# which is a training-time concern and lives in the training framework,
# not in a deterministic builder:
# - Lictor BUILDS from facts: no hand-written per-target exploit code
#   lives here (ronin exploits are the operator's, external, an opt-in
#   reference oracle), and no build layout fakes a technique it cannot
#   build;
# - the demo lab stays MINIMAL: no evaluation/campaign target (a name in
#   lib/, the build layouts, bin/ or the specs, or a directory under
#   lab/targets) and no oracle contract creeps back in, and no lab flag
#   value leaks into a spec (the oracle must stay blind).
#
# A red here means the repo grew something it must not keep: remove it,
# do not widen the patterns.
RSpec.describe "Lictor product integrity (builds from facts, minimal demo lab)" do
  root = File.expand_path("..", __dir__)
  files = ->(glob) { Dir.glob(File.join(root, glob)).select { |f| File.file?(f) } }
  rel = ->(f) { f.delete_prefix("#{root}/") }

  scanned = (files.call("lib/**/*") + files.call("spec/**/*.rb") + files.call("bin/*") +
    files.call("mcp_server/lib/**/*.rb"))
    .reject { |f| f == File.expand_path(__FILE__) }

  # an evaluation/campaign target name: foo-eval, foo_eval2, eval-001,
  # the mrN campaign tags, the ORACLE.md exploit contracts
  patterns = {
    "eval target name" => /[-_]eval\d*\b|\beval\d*[-_]/i,
    "campaign tag (mrN)" => /\bmr\d+\b/i,
    "oracle contract file" => /ORACLE(\.md)?\b/
  }

  patterns.each do |what, re|
    it "lib/, specs and the build layouts reference no #{what}" do
      hits = scanned.flat_map do |f|
        File.foreach(f).with_index(1).filter_map do |line, n|
          "#{rel.call(f)}:#{n}: #{line.strip}" if line.scrub.match?(re)
        end
      end
      expect(hits).to be_empty, "held-out material referenced:\n#{hits.join("\n")}"
    end
  end

  it "ships no ronin exploit code (only the review-first scaffold template)" do
    # a hand-written exploit is a class registered with ronin; the one
    # legitimate generator is lictor's scaffold TEMPLATE (an .erb draft
    # the operator reviews), which is not an exploit
    offenders = files.call("**/*").reject { |f| f.include?("/.git/") || f.end_with?(".erb") }
      .select do |f|
        next false unless File.size(f) < 2_000_000

        src = File.binread(f).scrub
        src.match?(%r{require\s+["']ronin/exploits/exploit["']}) ||
          src.match?(/class\s+\w+\s*<\s*(Ronin::Exploits::)?Exploit\b/)
      end
    offenders.reject! { |f| f == File.expand_path(__FILE__) }
    expect(offenders.map(&rel)).to be_empty
  end

  it "vendors no exploit repo and no evaluation target" do
    expect(File.exist?(File.join(root, "lab/ronin-repo"))).to be(false)
    expect(files.call("lab/targets/**/ORACLE*")).to be_empty
    expect(Dir.glob(File.join(root, "lab/targets/*")).map { |d| File.basename(d) }
      .grep(/eval|train|twin|\bmr\d/i)).to be_empty
  end

  it "the build layouts carry no alias pretending to build an unbuilt technique" do
    layouts = YAML.load_file(File.join(root, "lib/config/build_layouts.yml"))
    expect(layouts).not_to have_key("fmtstr_write")
    shapes = layouts.transform_values { |v| v["layout"] || v["variants"] }
    dupes = shapes.group_by { |_, s| s }.values.select { |g| g.size > 1 }.map { |g| g.map(&:first) }
    # ret2func/ret2win are the SAME technique under two names (the
    # historical alias, documented); any other shared shape is an alias
    expect(dupes - [%w[ret2func ret2win]]).to be_empty
  end

  it "no spec embeds a lab target's real flag" do
    flags = files.call("lab/targets/*/flag.txt").map { |f| File.read(f).strip }.reject(&:empty?)
    leaks = files.call("spec/**/*.rb").select { |f| flags.any? { |fl| File.read(f).include?(fl) } }
    expect(leaks.map(&rel)).to be_empty
  end
end
