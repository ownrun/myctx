//! `#[dbtype("schema.type", "schema.table.column")]` names the SQL types and columns that hold the
//! values of a Rust type. It does not change the type. `dbtype-lint` reads it and compares the rules.

use proc_macro::TokenStream;

#[proc_macro_attribute]
pub fn dbtype(_names: TokenStream, item: TokenStream) -> TokenStream {
    item
}
