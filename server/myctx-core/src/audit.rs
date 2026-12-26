/// Audit tables only take a JSON object.
pub fn normalized_audit_details(details: &serde_json::Value) -> serde_json::Value {
    if details.is_object() {
        details.clone()
    } else {
        serde_json::json!({})
    }
}
