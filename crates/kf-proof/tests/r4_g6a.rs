use std::collections::HashMap;

use kf_engine::connectors::registry::{execute, ConnectorContext};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use kf_proof::recording_replay::assert_group_matches_recordings;
use serde_json::json;

#[test]
fn r4_g6a_all_actions_match_recordings() {
    let summary = assert_group_matches_recordings("g6a");
    if std::env::var("KF_REPLAY_FILTER").ok().filter(|s| !s.is_empty()).is_none() {
        assert_eq!(summary.steps, 54, "G6a must have all 54 actions");
        assert_eq!(summary.cases, 809, "G6a must replay all 809 recorded cases");
    }
}

#[tokio::test]
async fn r4_g6a_elasticsearch_and_woocommerce_refuse_userinfo_and_dotdot() {
    let mut rewrites = HashMap::new();
    // Point to an unused loopback port; if any request leaked past guards, witness would catch it.
    rewrites.insert("https://shop.example.com".to_string(), "http://127.0.0.1:9".to_string());
    let http_opts = HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        test_origin_rewrites: rewrites,
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    let clock = || "2026-01-01T00:00:00.000Z".to_string();
    let witness = EffectWitness::default();

    let cases = [
        (
            "elasticsearch.elasticsearch_list_indices",
            json!({}),
            "API_KEY",
            json!({ "baseUrl": "https://u:p@shop.example.com", "username": "e", "password": "p" }),
        ),
        (
            "elasticsearch.elasticsearch_list_indices",
            json!({}),
            "API_KEY",
            json!({ "baseUrl": "https://shop.example.com/../x", "username": "e", "password": "p" }),
        ),
        (
            "elasticsearch.elasticsearch_api_request",
            json!({ "method": "GET", "path": "/_cat/indices" }),
            "API_KEY",
            json!({ "baseUrl": "https://u:p@shop.example.com", "username": "e", "password": "p" }),
        ),
        (
            "elasticsearch.elasticsearch_api_request",
            json!({ "method": "GET", "path": "/_cat/indices" }),
            "API_KEY",
            json!({ "baseUrl": "https://shop.example.com/../x", "username": "e", "password": "p" }),
        ),
        (
            "woocommerce.woocommerce_list_products",
            json!({}),
            "WOOCOMMERCE_API_KEY",
            json!({ "storeUrl": "https://u:p@shop.example.com", "consumerKey": "ck", "consumerSecret": "cs" }),
        ),
        (
            "woocommerce.woocommerce_list_products",
            json!({}),
            "WOOCOMMERCE_API_KEY",
            json!({ "storeUrl": "https://shop.example.com/../x", "consumerKey": "ck", "consumerSecret": "cs" }),
        ),
        (
            "woocommerce.woocommerce_api_request",
            json!({ "method": "GET", "path": "/products" }),
            "WOOCOMMERCE_API_KEY",
            json!({ "storeUrl": "https://u:p@shop.example.com", "consumerKey": "ck", "consumerSecret": "cs" }),
        ),
        (
            "woocommerce.woocommerce_api_request",
            json!({ "method": "GET", "path": "/products" }),
            "WOOCOMMERCE_API_KEY",
            json!({ "storeUrl": "https://shop.example.com/../x", "consumerKey": "ck", "consumerSecret": "cs" }),
        ),
    ];

    for (cid, inputs, auth_type, creds) in cases {
        let conn = ResolvedConnectorCreds {
            vendor: Some(cid.split('.').next().unwrap().to_string()),
            auth_type: auth_type.to_string(),
            creds: creds.clone(),
        };
        let ctx = ConnectorContext {
            component_id: cid,
            version: 1,
            inputs: &inputs,
            raw_inputs: &inputs,
            connection: Some(&conn),
            http_opts: &http_opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r-j26b",
            vertex_id: "v-j26b",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        };
        let err = execute(&ctx)
            .await
            .expect_err(&format!("{cid} with {creds} must be refused"));
        let _ = err;
    }
    assert!(
        witness.snapshot().is_empty(),
        "0 outbound requests may be sent for userinfo or dot-segment URLs: {:?}",
        witness.snapshot()
    );
}
