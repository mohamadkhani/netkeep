//! Routing split e2e: routing rules never grant access, and an allowed flow
//! follows the first matching routing rule.
//!
//! Run via `just e2e` against a running daemon. These tests need live packet
//! interception (`nfqueue_enabled=true`) and the `netkeep-cli` binary.

use e2e::{expect_variant, run_cli_json, serial_guard};

fn preflight() -> Option<String> {
    let _guard = serial_guard();
    e2e::require_daemon();
    let health = expect_variant(
        &run_cli_json(&["health"]).expect("health must succeed"),
        "Health",
    );
    if health["nfqueue_enabled"].as_bool() != Some(true) {
        eprintln!("skipping: daemon has nfqueue_enabled=false");
        return None;
    }
    Some(e2e::next_process())
}

struct Guard {
    rule_id: String,
    route_id: String,
    egress: Option<String>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = run_cli_json(&["delete-rule", &self.rule_id]);
        let _ = run_cli_json(&["route-rule", "delete", "--id", &self.route_id, "--force"]);
        if let Some(egress) = &self.egress {
            let _ = run_cli_json(&["egress", "delete", "--id", egress, "--force"]);
        }
    }
}

#[test]
#[ignore]
fn allow_plus_route_rule_steers_traffic() {
    if preflight().is_none() {
        return;
    }
    let egress = e2e::next_process().replace('_', "-");
    let rule_id = e2e::next_rule_id("e2e-allow-route");
    let route_id = e2e::next_rule_id("e2e-route");
    run_cli_json(&["egress", "upsert", "--id", &egress, "--name", &egress]).expect("create egress");
    let _guard = Guard {
        rule_id: rule_id.clone(),
        route_id: route_id.clone(),
        egress: Some(egress.clone()),
    };
    run_cli_json(&[
        "allow",
        "example.com",
        "--process",
        "curl",
        "--id",
        &rule_id,
    ])
    .expect("add allow rule");
    run_cli_json(&[
        "route-rule",
        "add",
        "example.com",
        "--process",
        "curl",
        "--via",
        &egress,
        "--id",
        &route_id,
    ])
    .expect("add route rule");
    let explained = expect_variant(
        &run_cli_json(&["explain", "--process", "curl", "example.com"]).expect("explain"),
        "Explain",
    );
    assert_eq!(explained["access"]["action"], "Allow");
    assert_eq!(explained["egress_id"], egress);
}

#[test]
#[ignore]
fn route_rule_alone_never_allows() {
    if preflight().is_none() {
        return;
    }
    let egress = e2e::next_process().replace('_', "-");
    let route_id = e2e::next_rule_id("e2e-route-only");
    run_cli_json(&["egress", "upsert", "--id", &egress, "--name", &egress]).expect("create egress");
    let _guard = Guard {
        rule_id: format!("unused-{}", e2e::next_rule_id("x")),
        route_id: route_id.clone(),
        egress: Some(egress.clone()),
    };
    run_cli_json(&[
        "route-rule",
        "add",
        "example.com",
        "--via",
        &egress,
        "--id",
        &route_id,
    ])
    .expect("add route rule");
    // No Allow rule exists for this process/destination: Explain must not
    // report Allow, whatever the routing list says. For an Ask verdict the
    // routing section is a preview of what happens *if* the user allows, so
    // `routing` may be present — but the verdict stays Ask and `target` (the
    // exit the packet path would use now) is not filled.
    let explained = expect_variant(
        &run_cli_json(&["explain", "--process", "curl", "example.com"]).expect("explain"),
        "Explain",
    );
    assert_ne!(explained["access"]["action"], "Allow");
    assert!(explained["target"].is_null());
}
