generator ref_epochs
    kind int_range
    output Int64
    min_int 1700000000
    max_int 1900000000
end

property sample_dataset_always_valid
    forall ref_sec: Int64 from ref_epochs
    invariant verify_sample_dataset_invariants(ref_sec)
    max_cases 24
    shrink_max_steps 4
end

scenario forum_sample_checks
    entry verify_sample_dataset_invariants
    seed 42
    event at 0ms call 1797249600
    assert inv_ok verify_sample_dataset_invariants(1797249600) == true
    assert n_issuers sample_issuer_count(1797249600) == 2
    assert n_listings sample_listing_count(1797249600) == 6
    assert alpha_upgrade sample_peer_alpha_upgrades(1797249600) == true
end
