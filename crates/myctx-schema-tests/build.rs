fn main() {
    // rstest lists the SQL tests at compile time. Rebuild for newly added files too.
    println!("cargo:rerun-if-changed=../myctx-schema/sql");
}
