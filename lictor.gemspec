# frozen_string_literal: true

require_relative "lib/lictor/version"

Gem::Specification.new do |spec|
  spec.name = "lictor"
  spec.version = Lictor::VERSION
  spec.authors = ["Gregory Epp"]
  spec.email = ["log0u7@users.noreply.github.com"]
  spec.license = "MIT"

  spec.summary = "Builds and delivers the payloads augure decided - handoff by default, everything trailed."
  spec.description = "Lictor consumes an augure decision (augure/decision@2) and carries it out: " \
                     "scan, acquire, fuzz, verify, plan, then assemble the payload from facts " \
                     "(measured offset, fact-resolved addresses, constraints applied) and deliver " \
                     "it over a socket. Handoff is the default, everything is trailed, the operator " \
                     "is the authorization. Lictor executes; it never decides."
  spec.homepage = "https://github.com/log0u7/lictor"
  spec.required_ruby_version = ">= 3.4"

  spec.metadata["source_code_uri"] = spec.homepage
  spec.metadata["changelog_uri"] = "#{spec.homepage}/blob/main/CHANGELOG.md"
  spec.metadata["bug_tracker_uri"] = "#{spec.homepage}/issues"
  spec.metadata["rubygems_mfa_required"] = "true"

  # Runtime payload only: the library, its data (build layouts, the scaffold
  # template), the user docs and the executable. Specs, tools/, the lab,
  # run artifacts and the dev Gemfile stay in the repo.
  spec.files = Dir.chdir(__dir__) do
    Dir.glob("lib/**/*.{rb,yml,erb}") +
      Dir.glob("docs/**/*.md").grep_v(%r{\Adocs/art/}) +
      %w[bin/lictor LICENSE README.md CHANGELOG.md SECURITY.md]
  end
  spec.bindir = "bin"
  spec.executables = ["lictor"]
  spec.require_paths = ["lib"]

  # Released alongside augure: the decision@2 contract needs the 0.3 line.
  spec.add_dependency "augure", "~> 0.3", ">= 0.3.1"
  spec.add_dependency "augure-profiler", "~> 0.3", ">= 0.3.1"
  spec.add_dependency "ronin-support", "~> 1.1"
  spec.add_dependency "ruby-nmap", "~> 1.0"
end
