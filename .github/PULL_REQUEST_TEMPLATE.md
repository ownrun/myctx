## Summary

-

## Verification

- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked` (and `tests/*.sql` if SQL/RLS changed)
- [ ] Rebuilt `crates/lifecontext-console/ui/dist/` if UI source changed
- [ ] Updated relevant docs if behavior or config changed
