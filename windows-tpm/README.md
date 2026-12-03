# Windows physical firmware TPM

This directory contains the corrected two-process timing runner, its
dependencies, and the source/MSVC build script for the Windows TPM Base
Services helper. No compiled executable or original state is shipped.

Use a dedicated native 64-bit Windows PC equipped with a TPM 2.0,
administrative approval, a Visual Studio x64 C++ toolchain and Windows
SDK. Use the recorded OpenSSL 4.0.2 and Python environment (Python 3.12.x,
cryptography 50.0.1 for the in-process path); the CLI alternative changes
the measurement. Keep results in a new, private directory. From the
archive root, after reviewing the local lab fixture requirements:

    powershell -NoProfile -File .\windows-tpm\impl\testbed\windows_tpm\build.ps1
    $env:GTR_CRYPTO_BACKEND = 'cryptography'
    py -3.12 -B .\windows-tpm\impl\testbed\reauth_physical_tpm_e2e_corrected.py --helper .\windows-tpm\impl\testbed\windows_tpm\tpm_nv.exe --trials 50 --rtt-ms 100 --output-root .\windows-results

Check the runner's logged effective backend and expected four prechecks.
The bundled helper module adds an explicit backend selector so the recorded
in-process backend is not silently replaced by a CLI from the user's PATH.
The runner defines two dedicated, previously unused NV indices, refuses
pre-existing fixtures, and attempts to remove only indices it allocated.
Do not use it with production or managed TPM state, bypass collisions,
clear the TPM, or accept the output of an earlier leftover run. Stop on any
partial cleanup and review the owned fixture list; never remove an
unidentified index. Physical measurements were not repeated from this
archive on the Mac.
