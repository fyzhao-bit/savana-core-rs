#[allow(unused_imports)] // used only by tests or by another platform's build
use savana_kernel_protocol::v2::{
    decode_kernel_service_request_envelope_v2, encode_kernel_service_request_envelope_v2,
    AbortInputRequestV2, BootIdV2, Digest32V2, DispatchExecutionRequestV2, Ed25519KeyIdV2,
    EndpointRoleV2, ExecutionTicketHandleV2, InputSessionHandleV2, KernelAgentOperationV2,
    KernelExecutorOperationV2, KernelIngressOperationV2, KernelServiceOperationV2,
    KernelServiceRequestEnvelopeV2, KernelServiceResponseEnvelopeV2, KernelServiceResponseV2,
    Nonce32V2, QueryByExecutionNonceRequestV2, RequestIdV2, ServiceIdentityV2, UnixMillisV2,
};
use savana_kernel_protocol::StableCode;

fn request(role: EndpointRoleV2, tag: u16) -> KernelServiceRequestEnvelopeV2 {
    KernelServiceRequestEnvelopeV2::from_authenticated_connection(
        role,
        RequestIdV2::new([1; 16]),
        BootIdV2::new([2; 32]),
        BootIdV2::new([3; 32]),
        ServiceIdentityV2::new([4; 32]),
        ServiceIdentityV2::new([5; 32]),
        Digest32V2::new([6; 32]),
        7,
        UnixMillisV2::new(1_000),
        operation(role, tag),
    )
    .unwrap()
}

fn operation(role: EndpointRoleV2, tag: u16) -> KernelServiceOperationV2 {
    match (role, tag) {
        (EndpointRoleV2::AgentKernel, 29) => KernelServiceOperationV2::agent(
            KernelAgentOperationV2::DispatchExecution(DispatchExecutionRequestV2::new(
                ExecutionTicketHandleV2::from_authority_entropy([29; 32]).unwrap(),
            )),
        ),
        (EndpointRoleV2::IngressKernel, 44) => KernelServiceOperationV2::ingress(
            KernelIngressOperationV2::AbortInput(AbortInputRequestV2::new(
                InputSessionHandleV2::from_authority_entropy([44; 32]).unwrap(),
            )),
        ),
        (EndpointRoleV2::KernelExecutor, 61) => {
            KernelServiceOperationV2::executor(KernelExecutorOperationV2::QueryByExecutionNonce(
                QueryByExecutionNonceRequestV2::new(
                    Nonce32V2::new([61; 32]),
                    Digest32V2::new([62; 32]),
                    Digest32V2::new([63; 32]),
                )
                .unwrap(),
            ))
        }
        _ => panic!("unsupported test operation"),
    }
}

#[test]
fn each_kernel_service_role_has_a_closed_operation_tag_set() {
    for (role, allowed) in [
        (EndpointRoleV2::AgentKernel, 29),
        (EndpointRoleV2::IngressKernel, 44),
        (EndpointRoleV2::KernelExecutor, 61),
    ] {
        let encoded = encode_kernel_service_request_envelope_v2(&request(role, allowed)).unwrap();
        assert_eq!(
            encode_kernel_service_request_envelope_v2(
                &decode_kernel_service_request_envelope_v2(&encoded).unwrap()
            )
            .unwrap(),
            encoded
        );
    }

    let wrong_role = KernelServiceRequestEnvelopeV2::from_authenticated_connection(
        EndpointRoleV2::IngressKernel,
        RequestIdV2::new([1; 16]),
        BootIdV2::new([2; 32]),
        BootIdV2::new([3; 32]),
        ServiceIdentityV2::new([4; 32]),
        ServiceIdentityV2::new([5; 32]),
        Digest32V2::new([6; 32]),
        7,
        UnixMillisV2::new(1_000),
        operation(EndpointRoleV2::AgentKernel, 29),
    );
    assert!(wrong_role.is_err());
}

#[test]
fn role_substitution_noncanonical_body_and_trailing_bytes_fail_closed() {
    let canonical =
        encode_kernel_service_request_envelope_v2(&request(EndpointRoleV2::AgentKernel, 29))
            .unwrap();
    let mut substituted = canonical.clone();
    substituted[4] = 0x03;
    assert_eq!(
        decode_kernel_service_request_envelope_v2(&substituted)
            .unwrap_err()
            .code(),
        StableCode::ProtocolUnknownOperation
    );

    let mut trailing = canonical;
    trailing.push(0);
    assert_eq!(
        decode_kernel_service_request_envelope_v2(&trailing)
            .unwrap_err()
            .code(),
        StableCode::ProtocolMalformedCbor
    );
}
