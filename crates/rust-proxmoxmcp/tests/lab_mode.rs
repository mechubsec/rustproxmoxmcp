//! `--lab-mode` waives two-person approval for every change set and lifts no
//! protection; `--protectedtag` (which requires it) is the only way to also
//! override guest protection.

mod common;

use common::{Route, TestServer, TokenSpec, call_with_token, default_guest_routes};
use serde_json::json;

fn spec(tools: &[&str]) -> TokenSpec {
    TokenSpec {
        clusters: vec!["pve3".to_owned()],
        tools: tools.iter().map(|tool| (*tool).to_owned()).collect(),
        guests: vec!["*".to_owned()],
    }
}

/// One LXC guest, 619, tagged `protected` or `test`.
fn destroy_routes(protected: bool) -> Vec<Route> {
    let resources: &'static [u8] = if protected {
        br#"{"data":[{"id":"lxc/619","type":"lxc","vmid":619,"name":"guest","node":"pve2","status":"stopped","tags":"protected"}]}"#
    } else {
        br#"{"data":[{"id":"lxc/619","type":"lxc","vmid":619,"name":"guest","node":"pve2","status":"stopped","tags":"test"}]}"#
    };
    vec![
        Route {
            path: "/api2/json/nodes",
            status: 200,
            body: br#"{"data":[{"node":"pve2","status":"online"}]}"#,
        },
        Route {
            path: "/api2/json/cluster/resources",
            status: 200,
            body: resources,
        },
        Route {
            path: "/api2/json/nodes/pve2/lxc/619/config",
            status: 200,
            body: br#"{"data":{"hostname":"guest","digest":"aabbccddeeff00112233445566778899aabbccdd","rootfs":"local-lvm:vm-619-disk-0,size=8G"}}"#,
        },
    ]
}

/// Plan a destroy of 619 under the given flags: `Ok(state)` or the refusal.
async fn plan_destroy(
    protected: bool,
    lab_mode: bool,
    protectedtag: bool,
) -> Result<(String, String), String> {
    let server = TestServer::start_with_lab_mode(
        spec(&["plan_proxmox_destroy", "delete_vm", "delete_container"]),
        destroy_routes(protected),
        lab_mode,
        protectedtag,
    )
    .await;
    let planned = call_with_token(
        &server,
        &server.token,
        "plan_proxmox_destroy",
        json!({"cluster": "pve3", "vmid": 619}),
    )
    .await?;
    Ok((
        planned["state"].as_str().unwrap_or_default().to_owned(),
        planned["preview"].as_str().unwrap_or_default().to_owned(),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroy_plan_matrix_follows_lab_mode_and_protectedtag() {
    // Lab off: nothing is waived, protection holds.
    let (state, _) = plan_destroy(false, false, false).await.expect("ordinary");
    assert_eq!(state, "Planned");
    let refused = plan_destroy(true, false, false)
        .await
        .expect_err("protected");
    assert!(refused.to_lowercase().contains("protected"), "{refused}");

    // Lab on: approval waived for ordinary guests, protection still holds.
    let (state, preview) = plan_destroy(false, true, false).await.expect("ordinary");
    assert_eq!(state, "Approved");
    assert!(!preview.contains("--protectedtag"), "{preview}");
    let refused = plan_destroy(true, true, false)
        .await
        .expect_err("protected");
    assert!(refused.to_lowercase().contains("protected"), "{refused}");

    // Lab on + protectedtag: protection is overridden and approval waived.
    let (state, _) = plan_destroy(false, true, true).await.expect("ordinary");
    assert_eq!(state, "Approved");
    let (state, preview) = plan_destroy(true, true, true).await.expect("protected");
    assert_eq!(state, "Approved");
    assert!(preview.contains("--protectedtag"), "{preview}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_new_vmid_is_waived_only_in_lab_mode() {
    for (lab_mode, expected) in [(false, "Planned"), (true, "Approved")] {
        let mut routes = default_guest_routes(617, false);
        routes.push(Route {
            path: "/api2/json/nodes/pve2/storage/local/content",
            status: 200,
            body: br#"{"data":[{"volid":"local:backup/vzdump-qemu-100-2024_01_01-00_00_00.vma.zst","vmid":"100","content":"backup"}]}"#,
        });
        let server = TestServer::start_with_lab_mode(
            spec(&["plan_restore_new_vmid", "restore_backup_new_vmid"]),
            routes,
            lab_mode,
            false,
        )
        .await;
        let planned = call_with_token(
            &server,
            &server.token,
            "plan_restore_new_vmid",
            json!({
                "cluster": "pve3",
                "node": "pve2",
                "target_vmid": 650,
                "kind": "qemu",
                "volid": "local:backup/vzdump-qemu-100-2024_01_01-00_00_00.vma.zst",
            }),
        )
        .await
        .expect("plan");
        assert_eq!(planned["state"], expected, "lab_mode={lab_mode}: {planned}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ha_rule_change_is_waived_only_in_lab_mode() {
    for (lab_mode, expected) in [(false, "Planned"), (true, "Approved")] {
        let routes = vec![
            Route {
                path: "/api2/json/cluster/resources",
                status: 200,
                body: br#"{"data":[{"id":"qemu/100","type":"qemu","vmid":100,"name":"a","node":"pve2","status":"running","tags":"test"},{"id":"qemu/101","type":"qemu","vmid":101,"name":"b","node":"pve3","status":"running","tags":"test"}]}"#,
            },
            Route {
                path: "/api2/json/cluster/ha/rules/keep-together",
                status: 500,
                body: br#"{"data":null,"errors":{"rule":"no such HA rule 'keep-together'"}}"#,
            },
            Route {
                path: "/api2/json/cluster/ha/rules",
                status: 200,
                body: br#"{"data":null}"#,
            },
        ];
        let server = TestServer::start_with_lab_mode(
            spec(&["plan_ha_rule_change", "create_ha_rule"]),
            routes,
            lab_mode,
            false,
        )
        .await;
        let planned = call_with_token(
            &server,
            &server.token,
            "plan_ha_rule_change",
            json!({
                "cluster": "pve3",
                "rule": "keep-together",
                "op": "create",
                "rule_type": "resource-affinity",
                "resources": ["vm:100", "vm:101"],
                "affinity": "positive"
            }),
        )
        .await
        .expect("plan");
        assert_eq!(planned["state"], expected, "lab_mode={lab_mode}: {planned}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_firewall_change_is_waived_only_in_lab_mode() {
    for (lab_mode, expected) in [(false, "Planned"), (true, "Approved")] {
        let server = TestServer::start_with_lab_mode(
            spec(&["plan_firewall_change", "create_firewall_rule"]),
            vec![Route {
                path: "/api2/json/nodes/pve2/firewall/rules",
                status: 200,
                body: br#"{"data":[]}"#,
            }],
            lab_mode,
            false,
        )
        .await;
        let planned = call_with_token(
            &server,
            &server.token,
            "plan_firewall_change",
            json!({
                "cluster": "pve3",
                "scope": "node",
                "node": "pve2",
                "object": "rule",
                "op": "create",
                "rule": {"rule_type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22"}
            }),
        )
        .await
        .expect("plan");
        assert_eq!(planned["state"], expected, "lab_mode={lab_mode}: {planned}");
    }
}
