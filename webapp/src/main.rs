mod api;
mod app;
mod diff;
mod doc_panels;
mod editor;
mod markdown;
mod routes;

fn main() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(app::App);
}
