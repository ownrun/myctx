fn main() {
    // sqlx::migrate! tracks existing files. Rebuild for newly added files too.
    println!("cargo:rerun-if-changed=../../database/sql/migrations");
    println!("cargo:rerun-if-changed=../../database/sql/rules");
}
