# V0.2.5 Crash / Timeout Analysis

Procedure: every artifact written under `crashes/` (prefix `<target>-`) or `deep-fuzz/<target>/` logs is preserved, hashed, and â€” if present â€” copied into `crashes/analysis/<artifact>/input.bin`, reproduced standalone with the exact binary (`-runs=1 -rss_limit_mb=2048 -timeout=25`), and classified by artifact type/log. Sanitizers are unavailable on this GNU toolchain, so crash classification is limited to exit status/libFuzzer markers; no artifact is discarded or hidden.

Summary: targets=7, crashes=0, timeouts=0, oom=0, artifact files=0.

No crash, timeout, OOM or slow-unit artifact files were produced during the V0.2.5 deep-fuzzing campaign. All deep runs exited 0 with no crash/timeout/OOM markers.
