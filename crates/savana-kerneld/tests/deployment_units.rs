use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const UNIT_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/systemd");
const CONFIG_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/config");

#[test]
fn private_kernel_approval_is_explicitly_opt_in_and_has_no_agent_credentials() {
    let unit = |name| fs::read_to_string(Path::new(UNIT_DIRECTORY).join(name)).unwrap();
    let socket = unit("savana-approvald-kernel-v04.socket");
    assert!(socket.contains("ListenStream=/run/savana/approvald/kerneld/approvald.sock"));
    assert!(socket.contains("FileDescriptorName=savana-kernel-approval"));
    assert!(socket.contains("After=systemd-tmpfiles-setup.service"));
    let directories = fs::read_to_string(
        Path::new(UNIT_DIRECTORY).join("../tmpfiles/savana-kernel-approval-v04.conf"),
    )
    .unwrap();
    assert!(directories
        .contains("d /run/savana/approvald/kerneld 0710 savana-approval savana-kernel - -"));
    for name in [
        "savana-approvald-kernel-v04.conf",
        "savana-kerneld-approval-v04.conf",
    ] {
        let body = unit(name);
        assert!(body.contains("Requires=savana-approvald-kernel-v04.socket"));
        assert!(!body.contains("NoNewPrivileges=no"));
        assert!(!body.contains("SupplementaryGroups="));
        assert!(!body.contains("agent-approval-v2.seed"));
    }
    let kernel = unit("savana-kerneld-approval-v04.conf");
    assert!(kernel.contains("LoadCredentialEncrypted=kernel-approval-v04.seed:/etc/savana/credentials/kerneld/kernel-approval-v04.seed.cred"));
    assert!(!unit("savana-kerneld.service").contains("kernel-approval-v04.seed"));
    assert!(!unit("savana-approvald.service").contains("savana-approvald-kernel-v04.socket"));
}

/// The benchmark harness units shipped beside the production daemons.
const EXPERIMENT_SERVICES: [&str; 3] = [
    "savana-protected-experiment.service",
    "savana-experiment-auth.service",
    "savana-experiment-operator.service",
];

#[test]
fn production_units_fix_every_listener_and_required_hardening_control() {
    let directory = Path::new(UNIT_DIRECTORY);
    let expected_descriptors = BTreeSet::from([
        "savana-agent-kernel",
        "savana-ingress-kernel",
        "savana-kernel-executor",
        "savana-agent-approval",
        "savana-ingress-approval",
        "savana-admin-approval",
        "savana-approval-http",
        "savana-jarvis-agent-control",
        "savana-jarvis-http",
        "savana-agent-http",
        "savana-ingress-http",
        "savana-managed-admin-v04",
        "savana-kernel-approval",
        "identity-measurement-v2",
    ])
    .into_iter()
    .map(str::to_owned)
    .collect();
    let mut observed_descriptors = BTreeSet::new();
    let mut observed_ports = BTreeSet::new();
    let mut services = 0;
    let mut identity_brokers = 0;
    let mut experiment_services = 0;
    let mut experiment_descriptors = BTreeSet::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let body = fs::read_to_string(&path).unwrap();
        match path.extension().and_then(|value| value.to_str()) {
            Some("service") => {
                if path.file_name().and_then(|v| v.to_str())
                    == Some("savana-identity-broker-v2.service")
                {
                    identity_brokers += 1;
                    for required in [
                        "User=root",
                        "Group=root",
                        "NoNewPrivileges=yes",
                        "CapabilityBoundingSet=CAP_SYS_PTRACE",
                        "AmbientCapabilities=",
                        "ProtectProc=default",
                        "ProcSubset=pid",
                        "ProtectSystem=strict",
                        "ProtectHome=yes",
                        "PrivateDevices=yes",
                        "DevicePolicy=closed",
                        "InaccessiblePaths=-/var/lib/savana -/etc/savana/credentials",
                        "RestrictAddressFamilies=AF_UNIX",
                        "IPAddressDeny=any",
                        "SocketBindDeny=any",
                        "MemoryDenyWriteExecute=yes",
                        "TasksMax=1",
                        "LimitNOFILE=128",
                    ] {
                        assert!(
                            body.lines().any(|line| line == required),
                            "broker omits {required}"
                        );
                    }
                    assert!(!body.contains("LoadCredential"));
                    assert!(!body.contains("StateDirectory="));
                    continue;
                }
                if EXPERIMENT_SERVICES.contains(&path.file_name().and_then(|v| v.to_str()).unwrap())
                {
                    // Benchmark harness units: never started by the kernel
                    // target, never restarted, and holding only encrypted
                    // credentials. They are not production daemons.
                    experiment_services += 1;
                    for required in [
                        "Type=exec",
                        "UMask=0077",
                        "NoNewPrivileges=yes",
                        "PrivateTmp=yes",
                        "PrivateDevices=yes",
                        "ProtectSystem=strict",
                        "ProtectHome=yes",
                        "Restart=no",
                    ] {
                        assert!(
                            body.lines().any(|line| line == required),
                            "{} omits {required}",
                            path.display()
                        );
                    }
                    assert!(!body.contains("LoadCredential="));
                    assert!(!body.contains("[Install]"));
                    continue;
                }
                services += 1;
                for required in [
                    "UMask=0077",
                    "RuntimeDirectoryMode=0711",
                    "NoNewPrivileges=yes",
                    "CapabilityBoundingSet=",
                    "AmbientCapabilities=",
                    "PrivateTmp=yes",
                    "PrivateDevices=yes",
                    "DevicePolicy=closed",
                    "ProtectSystem=strict",
                    "ProtectHome=yes",
                    "ProtectKernelTunables=yes",
                    "ProtectKernelModules=yes",
                    "ProtectKernelLogs=yes",
                    "ProtectControlGroups=yes",
                    "ProtectClock=yes",
                    "ProtectHostname=yes",
                    "ProtectProc=invisible",
                    "ProcSubset=pid",
                    "LockPersonality=yes",
                    "MemoryDenyWriteExecute=yes",
                    "RestrictRealtime=yes",
                    "RestrictSUIDSGID=yes",
                    "RestrictNamespaces=yes",
                    "RemoveIPC=yes",
                    "KeyringMode=private",
                    "SystemCallArchitectures=native",
                    "SocketBindDeny=any",
                ] {
                    assert!(
                        body.lines().any(|line| line == required),
                        "{} omits {required}",
                        path.display()
                    );
                }
                assert!(!body.contains("LoadCredential="));
                assert!(body.contains("LoadCredentialEncrypted="));
                if path.file_name().and_then(|value| value.to_str())
                    == Some("savana-kerneld.service")
                {
                    assert!(body
                        .lines()
                        .any(|line| line == "LoadCredentialEncrypted=connector-authority-v2.seed"));
                }
                if body.contains("StateDirectory=") {
                    assert!(
                        body.lines().any(|line| line == "StateDirectoryMode=0700"),
                        "{} does not keep its durable state private",
                        path.display()
                    );
                }
            }
            Some("socket") => {
                let descriptor = body
                    .lines()
                    .find_map(|line| line.strip_prefix("FileDescriptorName="))
                    .unwrap();
                let socket_name = path.file_name().and_then(|v| v.to_str()).unwrap();
                if EXPERIMENT_SERVICES
                    .contains(&socket_name.replace(".socket", ".service").as_str())
                {
                    assert!(experiment_descriptors.insert(descriptor.to_owned()));
                    assert!(body.lines().all(|line| !line.starts_with("ListenStream=")
                        || line.starts_with("ListenStream=/run/")));
                    continue;
                }
                assert!(observed_descriptors.insert(descriptor.to_owned()));
                if let Some(port) = body.lines().find_map(|line| {
                    line.strip_prefix("ListenStream=127.0.0.1:")
                        .and_then(|value| value.parse::<u16>().ok())
                }) {
                    assert!(observed_ports.insert(port));
                }
                assert!(!body.contains("ListenStream=0.0.0.0"));
                assert!(!body.contains("ListenStream=[::]"));
            }
            _ => {}
        }
    }
    assert_eq!(services, 5);
    assert_eq!(experiment_services, 3);
    assert_eq!(
        experiment_descriptors,
        BTreeSet::from([
            "savana-fused-model-v04".to_owned(),
            "savana-experiment-auth".to_owned(),
            "savana-experiment-operator".to_owned(),
        ])
    );
    assert_eq!(identity_brokers, 1);
    assert_eq!(observed_descriptors, expected_descriptors);
    assert_eq!(observed_ports, BTreeSet::from([8765, 8766, 8767, 8768]));
}

#[test]
fn managed_administration_socket_is_root_only_and_opt_in() {
    let directory = Path::new(UNIT_DIRECTORY);
    let socket =
        fs::read_to_string(directory.join("savana-kerneld-managed-admin-v04.socket")).unwrap();
    for required in [
        "ListenStream=/run/savana/kerneld/admin/managed-v04.sock",
        "FileDescriptorName=savana-managed-admin-v04",
        "SocketUser=root",
        "SocketGroup=root",
        "SocketMode=0600",
        "DirectoryMode=0711",
        "Service=savana-kerneld.service",
        "RemoveOnStop=yes",
    ] {
        assert!(
            socket.lines().any(|line| line == required),
            "missing {required}"
        );
    }
    assert_eq!(
        socket
            .lines()
            .filter(|line| line.starts_with("ListenStream="))
            .count(),
        1
    );
    for base in ["savana-kerneld.service", "savana-kernel.target"] {
        let body = fs::read_to_string(directory.join(base)).unwrap();
        assert!(!body.contains("savana-kerneld-managed-admin-v04.socket"));
    }
    let opt_in =
        fs::read_to_string(directory.join("savana-kerneld-managed-admin-v04.conf")).unwrap();
    for required in [
        "Requires=savana-kerneld-managed-admin-v04.socket",
        "After=savana-kerneld-managed-admin-v04.socket",
    ] {
        assert!(opt_in.lines().any(|line| line == required));
    }
}

#[test]
fn live_kernel_clients_expose_only_sighup_reload_to_systemd() {
    for unit in ["savana-agentd.service", "savana-ingressd.service"] {
        let body = fs::read_to_string(Path::new(UNIT_DIRECTORY).join(unit)).unwrap();
        assert!(body
            .lines()
            .any(|line| line == "ExecReload=/bin/kill -HUP $MAINPID"));
        assert_eq!(
            body.lines()
                .filter(|line| line.starts_with("ExecReload="))
                .count(),
            1,
            "{unit} must have one closed reload action"
        );
    }
}

#[test]
fn role_socket_groups_and_bootstrap_observation_shape_are_exact() {
    let unit = |name: &str| {
        fs::read_to_string(Path::new(UNIT_DIRECTORY).join(name))
            .unwrap_or_else(|error| panic!("cannot read {name}: {error}"))
    };
    for (name, user, group) in [
        (
            "savana-kerneld-agent.socket",
            "savana-kernel",
            "savana-agent",
        ),
        (
            "savana-kerneld-ingress.socket",
            "savana-kernel",
            "savana-ingress",
        ),
        ("savana-execd.socket", "savana-exec", "savana-kernel"),
        (
            "savana-approvald-agent.socket",
            "savana-approval",
            "savana-agent",
        ),
        (
            "savana-approvald-ingress.socket",
            "savana-approval",
            "savana-ingress",
        ),
        (
            "savana-approvald-kernel-v04.socket",
            "savana-approval",
            "savana-kernel",
        ),
    ] {
        let body = unit(name);
        assert!(body
            .lines()
            .any(|line| line == format!("SocketUser={user}")));
        assert!(body
            .lines()
            .any(|line| line == format!("SocketGroup={group}")));
        assert!(body.lines().any(|line| line == "SocketMode=0660"));
    }

    let observations: serde_json::Value = serde_json::from_slice(
        &fs::read(Path::new(CONFIG_DIRECTORY).join("service-observations-v2.example.json"))
            .unwrap(),
    )
    .unwrap();
    let services = observations.as_array().unwrap();
    assert_eq!(services.len(), 5);
    assert_eq!(
        services
            .iter()
            .map(|entry| entry["service"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["kerneld", "agentd", "ingressd", "approvald", "execd"]
    );
    assert_eq!(services[2]["endpoint"]["kind"], "loopback-tcp");
    assert_eq!(services[2]["endpoint"]["port"], 8767);
    assert_eq!(services[3]["endpoint"]["kind"], "loopback-tcp");
    assert_eq!(services[3]["endpoint"]["port"], 8766);
    assert!(services
        .iter()
        .all(|entry| entry["process_uid"].as_u64().is_some()
            && entry["process_gid"].as_u64().is_some()));
}
