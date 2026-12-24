generator ft_step
    kind int_range
    output Int64
    min_int 1
    max_int 11
end

property only_final_step_holds
    forall s: Int64 from ft_step
    invariant four_track_final_holds(s)
    max_cases 11
    shrink_max_steps 4
end

scenario comlink_site_boundaries
    entry four_track_final_holds
    seed 42
    event at 0ms call 11
    assert all_ok comlink_site_boundaries_ok() == true "timingAnswer, four-track receipts, cancel, and ties match"
end
