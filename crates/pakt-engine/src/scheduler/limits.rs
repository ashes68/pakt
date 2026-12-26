//! Shared slot-cap clamping for bounded ordered windows.

/// Clamp a requested thread ceiling by the hard slot cap and by the memory
/// budget expressed in KiB. `threads == 0` yields `0`; otherwise the result is
/// at least `1`, even when the budget fits no full reservation.
pub(crate) fn effective_slot_cap(
    threads: usize,
    max_slots: usize,
    budget_kib: u64,
    reserve_kib: u64,
) -> usize {
    if threads == 0 {
        return 0;
    }
    let reserve = reserve_kib.max(1);
    let budget_slots = (budget_kib / reserve) as usize;
    threads.min(max_slots).min(budget_slots).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_cap_respects_budget_cap_and_zero_threads() {
        assert_eq!(effective_slot_cap(8, 64, 98_304, 24_576), 4);
        assert_eq!(effective_slot_cap(64, 64, u64::MAX, 1), 64);
        assert_eq!(effective_slot_cap(8, 64, 1, 24_576), 1);
        assert_eq!(effective_slot_cap(0, 64, 98_304, 24_576), 0);
        assert_eq!(effective_slot_cap(8, 64, 100, 0), 8);
    }
}
