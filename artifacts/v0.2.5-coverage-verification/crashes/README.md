# V0.2.5 Crash / Timeout Handling Procedure

1. No crash, timeout, OOM or slow-unit artifact is deleted, hidden, or suppressed.
2. Any libFuzzer artifact written under `crashes/<target>-...` or
   `deep-fuzz/crashes/<target>-...` (or logged in a deep-fuzz run) is recorded
   with: artifact path, size, SHA-256, target, binary path and SHA-256, and
   full run log. (The V0.2.5 deep-fuzz runner's artifact prefix was
   `deep-fuzz/crashes/<target>-`; that directory is empty because no artifact
   was produced.)
3. `scripts/analyze-crashes.ps1` copies each artifact to
   `crashes/analysis/<artifact>/input.bin`, runs the exact same target binary
   standalone (`-runs=1 -rss_limit_mb=2048 -timeout=25`) and stores
   `standalone.log` alongside it.
4. Classification uses the artifact kind and standalone result
   (crash/deadly signal, timeout/slow unit, OOM, or other). Sanitizers
   (ASan/UBSan/TSan/MSan) are unavailable on the local `x86_64-pc-windows-gnu`
   build, so stack/cause classification may be limited; this limitation is
   recorded and never used to omit a finding.
5. Deep-fuzz run summaries (`deep-fuzz/<target>/summary.json`) and
   `crashes/crash-analysis.json` / `.md` record the final counts.

Result for this phase: see `crash-analysis.md` / `crash-analysis.json`.
