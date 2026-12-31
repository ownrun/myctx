fn main() {
    // sqlx::migrate! tracks existing files, and rstest lists the SQL tests. Rebuild for newly added files too.
    println!("cargo:rerun-if-changed=sql");
}
