# AURIX TC275 ML-KEM-768 experiment

This directory contains the recovered ADS project inputs that can be
included here, the original 583-file source manifest, separate
dependency lists, public test vectors, and mlkem-native notices.
[The manuscript data](../results-replay/data/tc275.csv) contain 9,000
operation-level timing, cycle, and stack observations. The recorded code
size is 27,710 B. This package did not rebuild or flash the firmware or
rerun the measurements.

The source manifest covers 77 files present here, 503 SDK files,
and three additional vendor files withheld pending permission
confirmation. The SDK and other vendor dependencies are listed
separately in [SDK-REQUIRED-FILES.csv](SDK-REQUIRED-FILES.csv) and
[VENDOR-REQUIRED-FILES.csv](VENDOR-REQUIRED-FILES.csv). An entry for
an omitted file verifies its recorded identity, not its bytes on this
machine. The archived `as-run.json` status was written before the
original project files were recovered and remains unchanged for
provenance.

From the archive root:

    python3 -B tc275/verify_project.py
    python3 -B results-replay/reproduce.py

Use the Windows AURIX Development Studio 1.10.40 / TASKING non-commercial
v1.1r8 Build 22011964 toolchain and the pinned iLLD/SDK identified in
[DEPENDENCIES.json](DEPENDENCIES.json). Obtain missing dependencies
under their applicable terms and verify their fingerprints. After
restoring the three missing vendor files and SDK, check the three pinned
files in the restored project:

    python3 -B tc275/check_source.py /path/to/restored/ADS/project

Use the Release configuration (TC27xD / QFP176, ShieldBuddy TC275,
`-O2 --tradeoff=4`) and have ADS regenerate local build recipes.
The ZIP contains no SDK, toolchain, firmware image, or generated
Release recipes. Only build and flash on dedicated, authorized
equipment. Do not erase the whole device or alter boot or protection
settings.

The benchmark used CPU0, 100 warm-up invocations per operation,
then three batches of 1,000 observations per operation. The measured
interval excludes randomness, preparation, correctness checks, and
UART. A 100 MHz STM clock converts ticks to time. CCNT cycles are
reported separately. The KAT fixture is public test data, not an
operational credential.
