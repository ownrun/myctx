mod app;
mod components;
mod editor;
mod pages;
mod routes;
mod search_preview;

fn main() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(app::App);
}
