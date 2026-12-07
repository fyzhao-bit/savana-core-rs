use super::DispatchQuotaLedgerV2;
use crate::v2::{
    AttemptKindV2, AuthenticatedEffectDispositionV2, DispatchQuotaCounterV2,
    DispatchQuotaReservationV2, DispatchQuotaSubjectV2, G4Error, VerifiedQuotaLimitV2,
};
use savana_kernel_protocol::v2::{Digest32V2, DurableRunIdV2, Nonce32V2};

fn digest(byte: u8) -> Digest32V2 {
    Digest32V2::new([byte; 32])
}

fn limit(value: u32, subject: DispatchQuotaSubjectV2) -> VerifiedQuotaLimitV2 {
    VerifiedQuotaLimitV2::new_for_test(value, 0x7a, subject)
}

#[test]
fn quota_admission_is_checked_and_branch_typed() {
    let tool = DispatchQuotaSubjectV2::tool_attempt(AttemptKindV2::ToolWrite);
    let release = DispatchQuotaSubjectV2::final_release(digest(7));
    assert_ne!(tool, release);

    let counter = DispatchQuotaCounterV2::new(1, 1);
    assert_eq!(
        DispatchQuotaReservationV2::reserve(
            counter,
            limit(2, tool),
            DurableRunIdV2::new([1; 32]),
            tool,
            digest(2),
            Nonce32V2::new([3; 32]),
        )
        .unwrap_err(),
        G4Error::QuotaExceeded
    );
}

#[test]
fn quota_conflicts_and_illegal_transitions_leave_ledger_unchanged() {
    let run = DurableRunIdV2::new([0x41; 32]);
    let subject = DispatchQuotaSubjectV2::tool_attempt(AttemptKindV2::ToolWrite);
    let dispatch = digest(0x42);
    let nonce = Nonce32V2::new([0x43; 32]);
    let mut ledger = DispatchQuotaLedgerV2::new();
    ledger
        .reserve_or_replay(limit(2, subject), run, subject, dispatch, nonce)
        .unwrap();
    assert_eq!(
        ledger
            .reserve_or_replay(
                limit(2, DispatchQuotaSubjectV2::final_release(digest(0x44)),),
                run,
                DispatchQuotaSubjectV2::final_release(digest(0x44)),
                digest(0x45),
                nonce,
            )
            .unwrap_err(),
        G4Error::StateConflict
    );
    assert_eq!(
        ledger.counter(run, subject).unwrap(),
        DispatchQuotaCounterV2::new(1, 0)
    );

    ledger
        .transition_or_replay(
            nonce,
            dispatch,
            AuthenticatedEffectDispositionV2::known_success_for_test(),
        )
        .unwrap();
    let before = ledger.counter(run, subject).unwrap();
    assert_eq!(
        ledger
            .transition_or_replay(
                nonce,
                dispatch,
                AuthenticatedEffectDispositionV2::failed_no_effect_for_test(),
            )
            .unwrap_err(),
        G4Error::InvalidQuotaTransition
    );
    assert_eq!(ledger.counter(run, subject).unwrap(), before);
}

#[test]
fn one_dispatch_subject_can_never_acquire_a_second_nonce() {
    let run = DurableRunIdV2::new([0x51; 32]);
    let subject = DispatchQuotaSubjectV2::tool_attempt(AttemptKindV2::ToolIrreversible);
    let dispatch = digest(0x52);
    let mut ledger = DispatchQuotaLedgerV2::new();
    ledger
        .reserve_or_replay(
            limit(2, subject),
            run,
            subject,
            dispatch,
            Nonce32V2::new([0x53; 32]),
        )
        .unwrap();
    let before = ledger.counter(run, subject).unwrap();

    assert_eq!(
        ledger
            .reserve_or_replay(
                limit(2, subject),
                run,
                subject,
                dispatch,
                Nonce32V2::new([0x54; 32]),
            )
            .unwrap_err(),
        G4Error::StateConflict
    );
    assert_eq!(ledger.counter(run, subject).unwrap(), before);
}

#[test]
fn quota_limit_is_immutable_after_first_policy_bound_reservation() {
    let run = DurableRunIdV2::new([0x61; 32]);
    let subject = DispatchQuotaSubjectV2::tool_attempt(AttemptKindV2::ToolWrite);
    let mut ledger = DispatchQuotaLedgerV2::new();
    ledger
        .reserve_or_replay(
            VerifiedQuotaLimitV2::new_for_test(1, 0x62, subject),
            run,
            subject,
            digest(0x63),
            Nonce32V2::new([0x64; 32]),
        )
        .unwrap();

    assert_eq!(
        ledger
            .reserve_or_replay(
                VerifiedQuotaLimitV2::new_for_test(2, 0x65, subject),
                run,
                subject,
                digest(0x66),
                Nonce32V2::new([0x67; 32]),
            )
            .unwrap_err(),
        G4Error::StateConflict
    );
    assert_eq!(
        ledger.counter(run, subject).unwrap(),
        DispatchQuotaCounterV2::new(1, 0)
    );
}

#[test]
fn quota_limit_capability_cannot_cross_subject_branches() {
    let tool = DispatchQuotaSubjectV2::tool_attempt(AttemptKindV2::ToolWrite);
    let release = DispatchQuotaSubjectV2::final_release(digest(0x91));
    let tool_limit = VerifiedQuotaLimitV2::new_for_test(100, 0x92, tool);

    assert_eq!(
        DispatchQuotaReservationV2::reserve(
            DispatchQuotaCounterV2::new(0, 0),
            tool_limit,
            DurableRunIdV2::new([0x93; 32]),
            release,
            digest(0x94),
            Nonce32V2::new([0x95; 32]),
        )
        .unwrap_err(),
        G4Error::InvalidQuotaLimit
    );
}
