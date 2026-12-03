# GT-R: symbolic verification artifact

These are the two Tamarin models used in Section 5.2. The model files and
recorded proof summaries are byte-for-byte copies of the files in
`gtr-artifact/07_formal_verification/` inside the public archive at
[the archived repository commit](https://github.com/smbyun5402/gtr-artifact/tree/3a26363cb0c52858e40c65eed28acdcec7d216e0).

| Model | Recorded result | Scope |
| --- | --- | --- |
| `gtr.spthy` | `gtr_tamarin_result.txt`: 5/5 lemmas verified | Uncompromised, pre-confirmation static-KEM core: executability, secrecy of the modeled value, agreement in both directions, and injective agreement at responder acceptance. |
| `gtr_adoption.spthy` | `gtr_adoption_tamarin_result.txt`: 9/9 lemmas verified | Adoption starting from matching candidates and treating authenticated adoption messages as typed facts. The acknowledgement-loss and replay witnesses establish existence, not universal progress. |

Run from this directory with Tamarin 1.12.0 and Maude available on the
command path (the recorded adoption run used Maude 3.5.1):

    tamarin-prover --prove --auto-sources gtr.spthy
    tamarin-prover --prove --auto-sources --quiet gtr_adoption.spthy

During archive preparation, a run that initially stalled completed with
both tools and the model files in a fresh temporary directory whose path
contained no spaces. The reverified lemma counts were 5 and 9. No model
or proof scope was changed.

The models do not verify the composition. No model establishes that the
concrete key schedule and tag checks create the authenticated facts consumed
by the adoption model. In particular, the adoption model does not share one
active version among competing executions for a peer. The legacy wording
about unforgeability in the adoption model header and recorded summary
should not be read as a proof by the separate static-KEM model. Neither
model machine-checks the FS-KEM mode, real TPM behavior, or the executable
implementation.

SHA-256 of the model files:

- gtr.spthy: 39d238216d7bf2ae6c407bef4582dd724252f7a7dc11993240b2a01324d66925
- gtr_adoption.spthy: 65e0e4c47bf2e4c15572d4c3af6229ac211388d346e50b97523526f419013e84

This bundle does not include third-party software or add a reuse license
beyond any terms attached to the source archive.
