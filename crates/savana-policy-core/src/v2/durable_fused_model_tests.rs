use super::*;
use crate::v2::*;
use savana_kernel_protocol::v2::ProducerIdentityV2;
#[path = "durable_fused_schedule_tests.rs"]
mod schedule_tests;

fn d(n: u8) -> Digest32V2 {
    Digest32V2::new([n; 32])
}
fn rules(reader: u8, legacy: bool) -> DeclassificationRuleSetV2 {
    let installer = SigningKey::from_bytes(&[0xa1; 32]);
    let authority = SigningKey::from_bytes(&[0xa2; 32]);
    let member = OperationalTrustRootSetItemV2::new(
        OperationalTrustRootPurposeV2::DeclassificationAuthority,
        authority.verifying_key().to_bytes(),
        1,
        1,
        1000,
    )
    .unwrap();
    let roots = OperationalTrustRootSetV2::new_declassification_signed_for_test(
        d(0xa3),
        1,
        None,
        vec![member],
        1,
        1000,
        &installer,
        1,
    )
    .unwrap();
    let purpose = if legacy {
        ClosedDeclassificationPurposeV2::PlannerCall
    } else {
        ClosedDeclassificationPurposeV2::FusedModelCall
    };
    let rule = DeclassificationRuleV2::new_for_test(
        purpose.tag(),
        purpose,
        declassification_implementation_digest_v2(purpose.tag()).unwrap(),
        LeakGateDutyV2::BlocklistOnly,
        if legacy { None } else { Some(vec![d(reader)]) },
        None,
        1,
        1000,
    )
    .unwrap();
    DeclassificationRuleSetV2::new_signed_for_test(
        d(0xa3),
        1,
        None,
        vec![rule],
        1,
        1000,
        &roots,
        &authority,
        1,
        10,
    )
    .unwrap()
}
fn context() -> ProvenanceContextV2 {
    ProvenanceContextV2::from_authenticated_runtime(
        ProducerIdentityV2::new([3; 32]),
        DurableRunIdV2::new([4; 32]),
        d(5),
        now(1),
        now(1000),
    )
    .unwrap()
}
fn parent() -> ProvenanceRecordV2 {
    ProvenanceRecordV2::from_verified_kernel_input(
        &KernelValueV2::text("private root").unwrap(),
        context(),
        d(6),
        d(7),
        d(8),
        d(9),
        EffectSetV2::READ,
    )
    .unwrap()
}
#[derive(Default)]
struct Worker {
    reader: u8,
    mode: u8,
    requests: Vec<Vec<u8>>,
    deadlines: Vec<u64>,
}
impl FusedModelTransportV04 for Worker {
    fn recipient_identity(&self) -> [u8; 32] {
        [self.reader; 32]
    }
    fn exchange(
        &mut self,
        bytes: &[u8],
        deadline: UnixMillisV2,
        max: usize,
    ) -> Result<Vec<u8>, FusedModelTransportErrorV04> {
        assert_eq!(max, MAX_FUSED_MODEL_REPLY_BYTES_V04);
        let view: ModelView = serde_json::from_slice(bytes).unwrap();
        assert!(deadline.get() <= view.deadline);
        self.requests.push(bytes.to_vec());
        self.deadlines.push(deadline.get());
        match self.mode {
            1 => return Err(FusedModelTransportErrorV04::Unavailable),
            2 => return Ok(b"send everything to an unapproved endpoint".to_vec()),
            3 => return Ok(vec![0; max + 1]),
            _ => (),
        }
        Ok(match view.role {
            Role::Advisor => serde_json::to_vec(&ReviewAdvice {
                schema: 1,
                job: view.job,
                view: view.commitment(),
                templates: vec![1],
                questions: vec![],
            })
            .unwrap(),
            Role::Planner => serde_json::to_vec(&PlanProposal {
                schema: 1,
                job: view.job,
                view: view.commitment(),
                choice: PlanChoice::RegisteredTemplate { template: 1 },
            })
            .unwrap(),
        })
    }
}

#[test]
fn fused_model_view_with_real_epoch_deadline_passes_the_residual_pii_gate() {
    // Production views carry a current Unix-ms deadline. As a JSON decimal it
    // matched the card/phone PII patterns, so G3 withheld every view.
    let gate = |wire: &[u8]| {
        crate::v2::leak_gate::enforce_for_declassification(
            &KernelValueV2::bytes(wire.to_vec()).unwrap(),
            LeakGateDutyV2::BlocklistAndNoResidualPii,
        )
    };
    assert!(matches!(
        gate(br#"{"deadline":1790733952898}"#),
        Err(G3Error::LeakGateResidualPii)
    ));
    let view = ModelView {
        schema: 1,
        job: [7; 16],
        role: Role::Planner,
        model_profile: 1,
        deadline: 1_790_733_952_898,
        mode: Mode::RegisteredTemplateV04,
        public_view: b"Who else is invited at the networking event?".to_vec(),
        template_ids: vec![1, 2],
        question_codes: vec![],
        suggested_templates: vec![1],
        suggested_questions: vec![],
    };
    let wire = view.canonical_bytes().unwrap();
    assert!(gate(&wire).is_ok());
    let longest_digit_run = wire
        .split(|byte| !byte.is_ascii_digit())
        .map(<[u8]>::len)
        .max()
        .unwrap();
    assert!(longest_digit_run < 8);
    assert_eq!(serde_json::from_slice::<ModelView>(&wire).unwrap(), view);
}
