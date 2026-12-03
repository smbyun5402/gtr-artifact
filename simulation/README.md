# Earlier policy simulations

The analytical simulations are separate from the physical measurements.
The files here are the model, runners and decision-guard tests from the
original public artifact. Use Python in a private working copy with
NumPy and Matplotlib, then run from this directory:

    python3 -B -m unittest -v test_reauth_sim
    python3 -B run_experiments.py
    python3 -B run_reauth_experiments.py
    python3 -B run_resync_experiments.py

The full sweeps can be long and write to their own results directory.
The four decision-guard checks were re-executed in the preparation
environment; the historical full sweeps were not. Their outputs represent
models, not reproduction of a radio link or hardware TPM. The deterministic
December controlled GT-R row is checked by the distinct results replay.
