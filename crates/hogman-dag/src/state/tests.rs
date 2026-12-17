use super::*;

#[test]
fn checked_next_rejects_u64_max_overflow() {
    assert_eq!(checked_next(0, "seq").unwrap(), 1);
    assert_eq!(checked_next(41, "epoch").unwrap(), 42);
    let err = checked_next(u64::MAX, "head_seq").expect_err("u64::MAX + 1 must fail");
    assert!(matches!(err, DagError::InvalidLog(ref m) if m.contains("overflow")));
}
