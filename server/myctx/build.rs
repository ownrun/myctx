fn main() {
    // sqlx::migrate! tracks existing files. Rebuild for newly added migrations too.
    println!("cargo:rerun-if-changed=../../postgres/migrations");
}
