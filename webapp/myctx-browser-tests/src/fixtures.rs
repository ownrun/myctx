use serde_json::{Value, json};

pub fn signed_in_me() -> Value {
    json!({
        "authenticated": true,
        "sources_enabled": false,
        "allow_secrets": false,
        "user_id": "22222222-2222-4222-8222-222222222222",
        "user": "alice",
        "display_name": "Alice",
        "target_space": "alice",
        "csrf_token": "fixture",
        "oidc_display_name": "Demo",
        "sources": [],
        "uploads": {
            "multipart_enabled": false,
            "single_shot_enabled": false,
            "upload_cutoff_bytes": 0,
            "max_blob_bytes": 0,
        },
    })
}

pub fn signed_in_secrets_me() -> Value {
    let mut val = signed_in_me();
    if let Some(obj) = val.as_object_mut() {
        obj.insert("allow_secrets".to_string(), json!(true));
    }
    val
}

pub fn empty_overview() -> Value {
    json!({
        "allowed_spaces": ["alice", "family"],
        "can_access_vault": false,
        "total_documents": 0,
        "email_count": 0,
        "archived_count": 0,
        "expiring_soon_count": 0,
        "circles": [],
        "spaces": [],
        "tags": [],
    })
}
