use std::any::TypeId;

use savana_kernel_protocol::v2::{
    EndpointRoleV2, JarvisBootstrapSelectorV2, RequestIdV2, TaskHandleV2,
};

#[test]
fn endpoint_roles_use_the_frozen_v2_tags() {
    let cases = [
        (EndpointRoleV2::JarvisAgentControl, 1_u8),
        (EndpointRoleV2::AgentKernel, 2),
        (EndpointRoleV2::IngressKernel, 3),
        (EndpointRoleV2::KernelExecutor, 4),
        (EndpointRoleV2::AgentApproval, 5),
        (EndpointRoleV2::IngressApproval, 6),
        (EndpointRoleV2::ApprovalAdmin, 7),
    ];

    for (role, tag) in cases {
        assert_eq!(minicbor::to_vec(role).unwrap(), [0x81, tag]);
    }
}

#[test]
fn selector_and_task_handle_remain_distinct_types() {
    assert_ne!(
        TypeId::of::<JarvisBootstrapSelectorV2>(),
        TypeId::of::<TaskHandleV2>()
    );
    assert_eq!(size_of::<JarvisBootstrapSelectorV2>(), 32);
    assert_eq!(size_of::<TaskHandleV2>(), 32);

    let request = RequestIdV2::new([1; 16]);
    assert_eq!(request.as_bytes(), &[1; 16]);
}
