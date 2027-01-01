//! What does a person see?
//!
//! Never knows: How the server works.

mod api;
mod app;
mod components;
mod diff;
mod editor;
mod pages;
mod routes;
mod search_preview;
mod systems;
mod ui;

fn main() {
    console_error_panic_hook::set_once();
    app::apply_saved_theme_sync();
    leptos::mount::mount_to_body(app::App);
}
