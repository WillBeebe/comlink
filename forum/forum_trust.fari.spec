generator peer_counts
    kind int_range
    output Int64
    min_int 0
    max_int 16
end

property permission_mode_partition
    forall c: Int64 from peer_counts
    invariant mode_is_deny_all_when_empty(true, c)
    max_cases 24
    shrink_max_steps 4
end

scenario forum_trust_checks
    entry open_issuer_allows_peer
    seed 42
    event at 0ms call "peer-any"
    assert cfg_ok trust_config_case_valid("forum.trust/v1", false, false, false) == true
    assert cfg_bad_schema trust_config_case_valid("forum.trust/v2", false, false, false) == false
    assert cfg_dup_issuer trust_config_case_valid("forum.trust/v1", true, false, false) == false
    assert cfg_bad_key trust_config_case_valid("forum.trust/v1", false, true, false) == false
    assert cfg_dup_peer trust_config_case_valid("forum.trust/v1", false, false, true) == false
    assert open_unrestricted mode_is_deny_all_when_empty(false, 0) == true
    assert auth_open trust_auth_matches("issuer-open", "peer-zeta", "ok") == true
    assert auth_deny_all trust_auth_matches("issuer-deny", "peer-delta", "unauthorized_issuer_for_peer") == true
    assert auth_allow_hit trust_auth_matches("issuer-scoped", "peer-delta", "ok") == true
    assert auth_allow_miss trust_auth_matches("issuer-scoped", "peer-alpha", "unauthorized_issuer_for_peer") == true
    assert auth_unknown trust_auth_matches("issuer-rogue", "peer-delta", "unknown_issuer") == true
end
