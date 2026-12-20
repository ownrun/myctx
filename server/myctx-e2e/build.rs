fn main() {
    // rstest expands the file list at compile time, including newly added suites.
    println!("cargo:rerun-if-changed=../../postgres/tests");
}
