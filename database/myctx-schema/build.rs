fn main() {
    // sqlx::migrate! tracks existing files. Rebuild for newly added files too.
    println!("cargo:rerun-if-changed=../sql/migrations");
    println!("cargo:rerun-if-changed=../sql/rules");
}
