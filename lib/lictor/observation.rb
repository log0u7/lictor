# frozen_string_literal: true

module Lictor
  # A build or delivery that failed is not a dead end: it is an
  # OBSERVATION the learning loop can consume. Instead of hand-tuning a
  # prior ("this technique never works here"), lictor emits a TYPED
  # reason the loop round-trips.
  #
  # Two round-trip paths, by design:
  #
  #   1. The outcome fact (TODAY, no schema change): every executed
  #      attempt already trails outcome(technique, success:bool), which
  #      Priors.from_trail folds into the bandit posterior. A typed
  #      failure is an executed attempt with success:false AND a reason
  #      tag - the posterior learns, the tag explains WHY for the audit.
  #
  #   2. The observed-fact atom (PROPOSED): a reason that is a property
  #      of the TARGET (not of this one attempt) should feed augure as a
  #      fact so the decision itself changes. augure's fact schema is
  #      closed (Facts::SCHEMA) and owned by augure; the atom below is
  #      the proposed shape to add there. Until it lands, lictor records
  #      the observation in the trail and does NOT inject an unknown
  #      predicate into the fact base (the strict parser would reject it
  #      - that refusal is the contract working, not a bug).
  #      See docs/decision-v2.md "Typed-failure round-trip".
  module Observation
    # The typed reasons. success is the happy path; the rest are the
    # ways a builder-delivered attempt does not reach the flag.
    REASONS = %i[success constraint_violated base_unresolved missing_primitive no_flag].freeze

    module_function

    # Classify a PayloadBuilder::BuildError message into a typed reason.
    # The build refuses loudly with a specific message; this maps that
    # message to the loop's vocabulary.
    def classify_build_error(message)
      case message
      when /\bconstraint\b/i then :constraint_violated
      when /no measured offset/i then :base_unresolved
      else :missing_primitive
      end
    end

    # The structured observation recorded in the trail and returned in
    # the executor result. detail is free text for the audit.
    def record(technique:, reason:, detail: nil)
      raise ArgumentError, "unknown reason #{reason.inspect}" unless REASONS.include?(reason)

      {technique: technique, reason: reason, detail: detail}
    end

    # The PROPOSED augure fact atom for a target-level observation (path
    # 2 above). Returns the atom text; NOT injected into a fact base
    # until the predicate is added to Facts::SCHEMA. target-level reasons
    # only: a one-attempt miss (no_flag with no further signal) is not a
    # target property.
    def proposed_atom(technique:, reason:)
      %(observed_outcome("#{technique}", "#{reason}").)
    end
  end
end
