generator wn_case
    kind int_range
    output Int64
    min_int 0
    max_int 4
end

property whats_new_escape_invariants
    forall idx: Int64 from wn_case
    invariant whats_new_card_escape_ok(idx)
    max_cases 8
    shrink_max_steps 2
end

scenario whats_new_boundaries
    entry whats_new_card_escape_ok
    seed 42
    event at 0ms call 2
    assert ok whats_new_boundaries_ok() == true "rendered trio HTML, UTF-8 safe escaping, and 512-byte cap hold"
end
