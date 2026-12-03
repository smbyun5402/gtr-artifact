# Changes made for public distribution

- Manuscript data and the two Tamarin models were carried over without
  modification.
- The separate WSL2 rerun exports per-attempt observations as JSONL
  and equivalent CSV. Key, transcript, and candidate fingerprints were
  removed from all nesting levels. Bilateral session/transcript equality
  was computed on the input evidence and retained as Boolean outcomes,
  without exposing digests. Candidate reuse and recovery counts are
  unchanged. The public checker verifies the retained outcomes and
  recomputes counts, medians, and p95; it cannot reconstruct the digests.
- Execution metadata are limited to exit codes, run dates, and the
  existing source-fingerprint audit. Raw execution logs, machine paths,
  command receipts, and the local controller-exception script were not
  carried into this bundle. No private observation digests are released.
- The TC275 SDK and three additional vendor files are listed by expected
  fingerprint. Machine-specific generated recipes and unfiltered build
  reports are omitted. No included measured-source file was edited.
