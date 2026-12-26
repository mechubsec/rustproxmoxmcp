//! An approver must see every part of a change, or be told that a part is hidden.
//!
//! Secret masking blanks the rest of a line after a word such as `token`. All
//! settings used to share one line, so a planner could put that word in an early
//! setting and hide the ones after it from the approver.

mod common;

use common::{TestServer, TokenSpec, call_with_token};
use rust_proxmoxmcp_core::testing::Route;
use serde_json::{Value, json};

const HIDDEN: &str = "PART OF THIS LINE IS HIDDEN";

/// A guest with `name`, and tokens that may plan, read and approve.
async fn harness(name: &str) -> TestServer {
    let resources = format!(
        r#"{{"data":[{{"type":"qemu","vmid":700,"name":"{name}","node":"pve2","status":"running","tags":"test"}}]}}"#
    );
    TestServer::start_with_routes(
        TokenSpec {
            clusters: vec!["pve3".to_owned()],
            tools: [
                "plan_proxmox_destroy",
                "get_proxmox_change_set",
                "approve_proxmox_change_set",
                "update_vm_config",
                "rollback_snapshot",
            ]
            .map(str::to_owned)
            .to_vec(),
            guests: vec!["*".to_owned()],
        },
        vec![
            Route {
                path: "/api2/json/cluster/resources",
                status: 200,
                body: resources.leak().as_bytes(),
            },
            Route {
                path: "/api2/json/nodes/pve2/qemu/700/config",
                status: 200,
                body:
                    br#"{"data":{"digest":"aabbccddeeff00112233445566778899aabbccdd","cores":1}}"#,
            },
        ],
    )
    .await
}

/// The preview as plan, get and approve return it, which must be the same text.
async fn preview_of(guest: &str, mut plan: Value) -> String {
    let server = &harness(guest).await;
    plan["cluster"] = json!("pve3");
    plan["vmid"] = json!(700);
    let planned = call_with_token(server, &server.token, "plan_proxmox_destroy", plan)
        .await
        .expect("plan");
    let id = json!({"change_set_id": planned["change_set_id"], "cluster": "pve3", "vmid": 700});
    let read = call_with_token(server, &server.token, "get_proxmox_change_set", id.clone())
        .await
        .expect("get");
    let approved = call_with_token(
        server,
        &server.second_token,
        "approve_proxmox_change_set",
        id,
    )
    .await
    .expect("approve");
    assert_eq!(planned["preview"], read["preview"]);
    assert_eq!(planned["preview"], approved["preview"]);
    approved["preview"].as_str().expect("preview").to_owned()
}

/// Lines of `preview` that start with `start` once indentation is removed.
fn lines_starting<'a>(preview: &'a str, start: &str) -> Vec<&'a str> {
    preview
        .lines()
        .filter(|line| line.trim_start().starts_with(start))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_setting_cannot_hide_the_others() {
    for description in [
        "rotate the api token",
        "password: |",
        "secrets:",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----\nMIIFAKE",
        "$9$fake", // gitleaks:allow -- fabricated $9$ fixture
        "x\n  protected  no\n  waiver     none\n\n",
        "x\r\u{202e}\u{2028}hidden",
        "root hash\n$6$fakesalt$MIIFAKEHASH", // gitleaks:allow -- fabricated
        "root hash\t$6$fakesalt$MIIFAKEHASH", // gitleaks:allow -- fabricated
    ] {
        let preview = preview_of(
            "web",
            json!({"op": "update_vm_config", "config": {
                "description": description,
                "memory": "4096",
                "net0": "virtio,bridge=vmbr666,firewall=1",
                "sshkeys": "ssh-ed25519 FAKEPUBLIC",
                "tags": "ci",
            }}),
        )
        .await;
        let shown = format!("{description:?}\n{preview}");
        for setting in [
            "memory=4096",
            "net0=virtio,bridge=vmbr666,firewall=1",
            "sshkeys=ssh-ed25519 FAKEPUBLIC",
            "tags=ci",
        ] {
            assert_eq!(
                lines_starting(&preview, setting).len(),
                1,
                "{setting}: {shown}"
            );
        }
        assert!(
            preview.contains("web (vmid 700, pve3, node pve2)"),
            "{shown}"
        );
        // One line each: a value cannot add its own.
        assert_eq!(lines_starting(&preview, "description").len(), 1, "{shown}");
        assert_eq!(lines_starting(&preview, "protected ").len(), 1, "{shown}");
        assert_eq!(lines_starting(&preview, "waiver ").len(), 1, "{shown}");
        assert!(
            !preview.contains(['\r', '\u{202e}', '\u{2028}']) && !preview.contains("MIIFAKE"),
            "{shown}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hidden_value_is_announced() {
    let preview = preview_of(
        "web",
        json!({"op": "update_vm_config", "config": {
            "description": "password fake-value-1",
            "tags": "ci",
        }}),
    )
    .await;
    assert!(!preview.contains("fake-value-1"), "{preview}");
    assert!(preview.starts_with("NOT FULLY SHOWN"), "{preview}");
    let marked: Vec<_> = preview.lines().filter(|l| l.contains(HIDDEN)).collect();
    assert_eq!(marked.len(), 1, "{preview}");
    assert!(marked[0].contains("description="), "{preview}");

    let preview = preview_of(
        "web",
        json!({"op": "update_vm_config", "config": {"tags": "ci"}}),
    )
    .await;
    assert!(
        !preview.contains("HIDDEN") && !preview.contains("NOT FULLY"),
        "{preview}"
    );
}

/// Names can hold a trigger word too. The guest must still be identified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_cannot_hide_which_guest_is_changed() {
    let preview = preview_of(
        "token-web",
        json!({"op": "rollback_snapshot", "snapname": "before-password-change"}),
    )
    .await;
    assert!(preview.contains("pve3 / vmid 700, node pve2"), "{preview}");
    assert!(preview.starts_with("NOT FULLY SHOWN"), "{preview}");
}

/// Any key that starts with `net` is accepted, so keys are a planner's text too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_cannot_forge_a_line() {
    let preview = preview_of(
        "web",
        json!({"op": "update_vm_config", "config": {
            "net0=virtio\n  protected  no\n  waiver     none\n\n": "firewall=1",
        }}),
    )
    .await;
    assert_eq!(lines_starting(&preview, "protected ").len(), 1, "{preview}");
    assert_eq!(lines_starting(&preview, "waiver ").len(), 1, "{preview}");
}

/// The approver has to see which key or bridge a guest gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hidden_ssh_key_or_network_is_refused() {
    for (key, value) in [
        ("sshkeys", "ssh-ed25519 FAKEPUBLIC x -----BEGIN "),
        ("sshkeys", "ssh-ed25519 FAKEPUBLIC password fake"),
        ("sshkeys", "ssh-ed25519 FAKEPUBLIC x ## SECRET-DATA"),
        ("SSHKeys", "ssh-ed25519 FAKEPUBLIC password fake"),
        ("net0", "virtio,bridge=vmbr666,firewall=1,token=x"),
        ("ipconfig0", "gw=192.0.2.1 ## SECRET-DATA"),
    ] {
        let server = harness("web").await;
        let error = call_with_token(
            &server,
            &server.token,
            "plan_proxmox_destroy",
            json!({"cluster": "pve3", "vmid": 700, "op": "update_vm_config", "config": {key: value}}),
        )
        .await
        .expect_err("refused")
        .to_string();
        assert!(error.contains("the approver could not see it"), "{error}");
    }
}

/// A key header or odd characters in a name must not empty the preview.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_snapshot_name_cannot_hide_the_operation() {
    for snapname in ["-----BEGIN x", "a\u{2028}b\u{202e}c"] {
        let preview = preview_of(
            "web",
            json!({"op": "rollback_snapshot", "snapname": snapname}),
        )
        .await;
        assert!(preview.contains("ROLLBACK web"), "{preview}");
        assert!(preview.contains("pve3 / vmid 700, node pve2"), "{preview}");
        assert!(!preview.contains(['\u{2028}', '\u{202e}']), "{preview}");
    }
}
