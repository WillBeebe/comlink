generator rev_floors
    kind int_range
    output Int64
    min_int 2
    max_int 64
end

property rollback_beats_expiry_invariant
    forall hw: Int64 from rev_floors
    invariant monotonic_rollback_property(hw, 0)
    max_cases 24
    shrink_max_steps 4
end

scenario forum_directory_checks
    entry first_upsert_accepted
    seed 42
    event at 0ms call 2
    assert upsert_accept upsert_case_matches(false, 0, 1, false, 900, 2000, 1000, 0, "accepted") == true
    assert upsert_rollback upsert_case_matches(true, 3, 2, false, 900, 3000, 2000, 0, "rollback") == true
    assert upsert_replay upsert_case_matches(true, 3, 3, false, 900, 3000, 1000, 0, "replay_revision") == true
    assert upsert_equivoc upsert_case_matches(true, 3, 3, true, 900, 3000, 1000, 0, "equivocation") == true
    assert upsert_skew_reject upsert_case_matches(false, 0, 1, false, 1015, 3000, 1000, 0, "not_yet_valid") == true
    assert upsert_skew_ok upsert_case_matches(false, 0, 1, false, 1015, 3000, 1000, 30, "accepted") == true
    assert upsert_exact_exp upsert_case_matches(false, 0, 1, false, 900, 1000, 1000, 0, "expired") == true
    assert upsert_exp_super expired_supersedes_sets_flags(1, 2) == true
    assert ts_ns_boundary ts_before(1000, 999999999, 1001, 0) == true
    assert rank_top sample_ranking_top_peer() == true
end
