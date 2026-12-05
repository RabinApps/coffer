# memory-0.1.0 fixture

A coffer-memory database written by the released 0.1.0 binary (tag `v0.1.0`),
used by `opens_fixture_written_by_0_1_0` in `src/memory/store.rs` to prove that
legacy rows (schema version 1, legacy AAD) still read and migrate.

- `memory.key` is a **throwaway test key**. It protects nothing and must never
  be used for real data.
- `memory.db` holds two memories for agent `alex`, listed in `expected.json`.
- The agent token used to write them was a throwaway test string and is not
  recorded here.

Regenerate only by rebuilding the v0.1.0 binary and repeating the same steps.
