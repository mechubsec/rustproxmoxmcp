//! A `protected` guest is refused by every mutating tool.
//!
//! The first test reads the server's own `tools/list`, so registering a new
//! mutating tool without adding it here fails the build's tests.

mod common;

use common::{Route, TestServer, TokenSpec, default_guest_routes};
use mecmcp_transport::LimitsConfig;
use rust_proxmoxmcp_core::tier::{Tier, WRITE_TOOLS, tier_of};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;

const VOLID: &str = "local:backup/vzdump-lxc-617-2024_01_01-00_00_00.tar.zst";

/// Mutating tools this file does not call directly, each with the reason.
const NOT_CALLED: &[&str] = &[
    // Names a storage, never a guest.
    "download_iso",
    // Need a change set; `approve_and_apply_see_a_tag_added_after_the_plan`
    // covers the destroy pair, the others share the same gate.
    "approve_proxmox_change_set",
    "apply_proxmox_change_set",
    "approve_firewall_change",
    "apply_firewall_change",
    "approve_ha_rule_change",
    "apply_ha_rule_change",
    "apply_restore_new_vmid",
];

/// Every mutating tool aimed at a protected guest (QEMU 905, LXC 617), with
/// the text its refusal must carry.
fn cases() -> Vec<(&'static str, Value, &'static str)> {
    let vm = json!({"cluster": "pve3", "vmid": 905});
    let container = json!({"cluster": "pve3", "vmid": 617});
    let backup =
        |mode: &str| json!({"cluster": "pve3", "vmid": 905, "storage": "local", "mode": mode});
    let create = |vmid: u32| json!({"cluster": "pve3", "node": "pve2", "vmid": vmid, "config": {}});
    vec![
        ("start_vm", vm.clone(), "is protected"),
        ("stop_vm", vm.clone(), "is protected"),
        ("shutdown_vm", vm.clone(), "is protected"),
        ("reset_vm", vm.clone(), "is protected"),
        ("start_container", container.clone(), "is protected"),
        ("stop_container", container.clone(), "is protected"),
        ("restart_container", container.clone(), "is protected"),
        (
            "update_container_resources",
            json!({"cluster": "pve3", "vmid": 617, "cores": 1}),
            "is protected",
        ),
        (
            "resize_disk",
            json!({"cluster": "pve3", "vmid": 905, "disk": "scsi0", "size": "+1G"}),
            "is protected",
        ),
        (
            "create_snapshot",
            json!({"cluster": "pve3", "vmid": 905, "snapname": "before"}),
            "is protected",
        ),
        ("create_backup", backup("snapshot"), "is protected"),
        ("create_backup", backup("suspend"), "is protected"),
        ("create_backup", backup("stop"), "is protected"),
        (
            "clone_vm",
            json!({"cluster": "pve3", "vmid": 905, "newid": 700}),
            "is protected",
        ),
        ("create_vm", create(905), "protected pin"),
        // Not pinned: the guest is protected by its tag, and it exists.
        ("create_container", create(617), "already exists"),
        (
            "stop_task",
            json!({"cluster": "pve3", "upid": "UPID:pve2:0000000d:0000000d:0000000d:vzdump:905:root@pam:"}),
            "is protected",
        ),
        ("plan_proxmox_destroy", container, "is protected"),
        (
            "plan_firewall_change",
            json!({"cluster": "pve3", "scope": "guest", "object": "rule", "op": "create",
                   "vmid": 617, "rule": {"rule_type": "in", "action": "ACCEPT"}}),
            "is protected",
        ),
        (
            "plan_ha_rule_change",
            json!({"cluster": "pve3", "rule": "keep-apart", "op": "create",
                   "rule_type": "resource-affinity", "resources": ["vm:905", "ct:617"],
                   "affinity": "negative"}),
            "is protected",
        ),
        // The archive's owner, 617, is protected.
        (
            "plan_restore_new_vmid",
            json!({"cluster": "pve3", "node": "pve2", "target_vmid": 650, "kind": "lxc",
                   "volid": VOLID}),
            "is protected",
        ),
    ]
}

fn all_write_tools() -> TokenSpec {
    TokenSpec {
        clusters: vec!["pve3".to_owned()],
        tools: WRITE_TOOLS.iter().map(|tool| (*tool).to_owned()).collect(),
        guests: vec!["*".to_owned()],
    }
}

async fn server(protected: bool) -> TestServer {
    let mut routes = default_guest_routes(617, protected);
    routes.push(Route {
        path: "/api2/json/nodes/pve2/storage/local/content",
        status: 200,
        body: br#"{"data":[{"volid":"local:backup/vzdump-lxc-617-2024_01_01-00_00_00.tar.zst","vmid":"617","content":"backup"}]}"#,
    });
    TestServer::start_with_config_on_state_and_limits_and_direct_commit(
        all_write_tools(),
        routes,
        Arc::new(rust_proxmoxmcp_core::waiver::WaiverFile::empty()),
        false,
        None,
        LimitsConfig::default(),
        // Allowed, so a refusal below can only come from the guest checks.
        mecmcp_audit::DirectCommitPolicy::new(true),
    )
    .await
}

async fn registered_tools(h: &TestServer) -> Vec<String> {
    let (url, token) = (h.url.clone(), h.token.clone());
    let listed = tokio::task::spawn_blocking(move || {
        let client = mecmcp_transport::test_client::McpClient::new(&url)
            .expect("client")
            .with_bearer(&token);
        let session = client.initialize().expect("initialize");
        client.tools_list(&session).expect("tools/list")
    })
    .await
    .expect("join");
    listed["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("no tools in {listed}"))
        .iter()
        .map(|tool| tool["name"].as_str().expect("name").to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_mutating_tool_refuses_a_protected_guest() {
    let h = server(true).await;

    let covered: BTreeSet<&str> = cases()
        .iter()
        .map(|(tool, _, _)| *tool)
        .chain(NOT_CALLED.iter().copied())
        .collect();
    let registered = registered_tools(&h).await;
    assert!(registered.iter().any(|tool| tool == "start_vm"));
    for tool in &registered {
        // An unclassified name counts as mutating.
        assert!(
            tier_of(tool) == Some(Tier::Read) || covered.contains(tool.as_str()),
            "'{tool}' changes state: send it through GuestIndex::authorize and add a case here"
        );
    }

    let calls = cases()
        .into_iter()
        .map(|(tool, args, _)| (tool, args))
        .collect();
    let results = common::call_many_on_one_session(&h, &h.token, calls)
        .await
        .expect("session");
    for ((tool, args, expected), result) in cases().into_iter().zip(results) {
        let error = result.expect_err(&format!("{tool} {args} must be refused"));
        assert!(error.contains(expected), "{tool} {args}: {error}");
    }

    let sent: Vec<_> = h
        .requests()
        .into_iter()
        .filter(|request| request.method != "GET")
        .map(|request| (request.method, request.path))
        .collect();
    assert!(sent.is_empty(), "reached Proxmox: {sent:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approve_and_apply_see_a_tag_added_after_the_plan() {
    let target = json!({"cluster": "pve3", "vmid": 617});
    for approve_first in [false, true] {
        let h = server(false).await;
        let planned = common::call(&h, "plan_proxmox_destroy", target.clone())
            .await
            .expect("plan while unprotected");
        let args = json!({
            "change_set_id": planned["change_set_id"], "cluster": "pve3", "vmid": 617
        });
        if approve_first {
            common::call_with_token(
                &h,
                &h.second_token,
                "approve_proxmox_change_set",
                args.clone(),
            )
            .await
            .expect("approve while unprotected");
        }

        h.replace_route(default_guest_routes(617, true).swap_remove(1));

        let (token, tool) = if approve_first {
            (&h.token, "apply_proxmox_change_set")
        } else {
            (&h.second_token, "approve_proxmox_change_set")
        };
        let error = common::call_with_token(&h, token, tool, args)
            .await
            .expect_err("protected since the plan");
        assert!(error.contains("is protected"), "{tool}: {error}");
    }
}
