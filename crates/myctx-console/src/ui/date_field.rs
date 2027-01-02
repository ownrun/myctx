use std::sync::atomic::{AtomicU64, Ordering};

use leptos::prelude::*;
use myctx_console_api::Timestamp;

static NEXT_FIELD_ID: AtomicU64 = AtomicU64::new(1);

/// The day of a record's date, such as `2026-12-31`, or nothing. The server keeps a day as its midnight in UTC.
pub fn date_text(at: Option<Timestamp>) -> String {
    at.map_or_else(String::new, |at| at.strftime("%Y-%m-%d").to_string())
}

/// The browser sends no form while a date is half typed.
#[component]
pub fn DateField(#[prop(into)] label: String, value: RwSignal<String>) -> impl IntoView {
    let id = format!("date-{}", NEXT_FIELD_ID.fetch_add(1, Ordering::Relaxed));
    view! {
        <div class="field">
            <label for=id.clone()>{label}</label>
            <input
                id=id
                type="date"
                min="0001-01-01"
                max="9999-12-30"
                prop:value=move || value.get()
                on:input=move |ev| value.set(event_target_value(&ev))
            />
        </div>
    }
}
