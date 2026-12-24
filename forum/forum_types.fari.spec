generator avail_inputs
    kind utf8
    output Utf8
    min_len 1
    max_len 16
end

property availability_rank_matches_valid
    forall s: Utf8 from avail_inputs
    invariant availability_valid_iff_nonneg(s)
    max_cases 32
    shrink_max_steps 8
end

scenario forum_types_checks
    entry is_valid_availability
    seed 42
    event at 0ms call "available"
    assert schema_listing is_valid_schema("forum.listing/v1", "forum.listing/v1") == true
    assert schema_trust is_valid_schema("forum.trust/v1", "forum.trust/v1") == true
    assert schema_dir is_valid_schema("forum.directory/v1", "forum.directory/v1") == true
    assert schema_wm is_valid_schema("forum.watermarks/v1", "forum.watermarks/v1") == true
    assert schema_rep is_valid_schema("agent-report/v1", "agent-report/v1") == true
    assert proj_name check_report_project("forum") == true
    assert adv_prefix advisory_notice_is_non_authorizing() == true
    assert avail_ok is_valid_availability("available") == true
    assert avail_bad is_valid_availability("maintenance") == false
    assert avail_order availability_ranking_monotonic() == true
    assert parse_avail_bad parse_availability_ok("unknown") == false
    assert rep_ok report_envelope_ok("agent-report/v1", "forum", "ok", "verified", true) == true
    assert rep_bad_status report_envelope_ok("agent-report/v1", "forum", "warn", "verified", true) == false
    assert rep_empty_sum report_envelope_ok("agent-report/v1", "forum", "attention", "   ", true) == false
    assert rep_env_valid build_report_valid("attention", "skipped expired") == true
    assert rep_env_sev report_status_severity("error") == 2
    assert tok_valid is_valid_token("peer-alpha") == true
    assert tok_empty is_valid_token("") == false
    assert tok_lead_space is_valid_token(" peer-alpha") == false
    assert tok_trail_space is_valid_token("peer-alpha\n") == false
    assert ts_after_ns timestamp_after(100, 1, 100, 0) == true
    assert ts_after_eq timestamp_after(100, 5, 100, 5) == false
    assert listing_valid listing_pair_ok("forum.listing/v1", "peer-alpha", "issuer-main", 1, 1000, 2000, "code.review", "go.test", "available", 4) == true
    assert listing_offline_slots listing_pair_ok("forum.listing/v1", "peer-alpha", "issuer-main", 1, 1000, 2000, "code.review", "", "offline", 1) == false
    assert listing_dup_cap listing_pair_ok("forum.listing/v1", "peer-alpha", "issuer-main", 1, 1000, 2000, "code.review", "code.review", "busy", 0) == false
    assert listing_bad_schema listing_bad_schema_code("forum.listing/v2") == true
    assert rej_code rejection_code_matches("equivocation", "equivocation") == true
    assert rej_unknown rejection_code_matches("other", "verification_failed") == true
    assert fatal_exp is_fatal_rejection("expired", false) == true
    assert skip_exp is_fatal_rejection("expired", true) == false
    assert fatal_rollback is_fatal_rejection("rollback", true) == true
end
