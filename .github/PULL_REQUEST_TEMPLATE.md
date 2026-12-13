## Summary

<!-- What does this PR change and why? -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Protocol / wire format change
- [ ] Documentation / CI
- [ ] Breaking change

## Checklist

- [ ] `cargo test --workspace --all-targets --locked`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo fmt --all -- --check`
- [ ] Production LoC <= 5,200 and test LoC <= 2,250 (`bash scripts/check_loc.sh`, default limits)
- [ ] No unsafe code; no `.unwrap()`, `.expect()`, `todo!()` or `unimplemented!()` in production
- [ ] Tests added or updated for changed behavior; assertions and regressions preserved
- [ ] Combat QA has `FAIL_COUNT=0` and exit 0 for transport, routing or lifecycle changes
- [ ] [SPEC.md](../SPEC.md) and [THREAT_MODEL.md](../THREAT_MODEL.md) updated where applicable
- [ ] Documentation links, commands, versions and recorded metrics checked

<!-- For docs-only changes, identify checks that do not apply and record the
     documentation validation performed. See CONTRIBUTING.md for the current split LoC budget. -->

## Related issues

Closes #
