# V0.2.5 `cargo fuzz cmin` Short-Path Validation

Original workspace path (contains spaces): C:\Users\Rahim\Documents\Default Project\layertrace
Short-path workspace (no spaces): D:\v25cmin
Source of the failure in V0.2.4: libFuzzer's Command::toString() concatenates merge child arguments without Windows quoting, so system() splits paths with spaces (GetFileAttributesA() failed for 'Project\...'). Staging the project, binary, corpus copy, temp dirs and artifact prefix under a short no-space path avoids that limitation.

| Check | Result |
|---|---|
| Short workspace staged on D: (no spaces) | True |
| cmin exit code (success case) | 0 |
| Child merge spawned (MERGE-OUTER present) and succeeded | child_ran=True, success=True |
| No path-with-spaces attr error | True |
| Working copy replaced with minimized output | before 1519/1465214 -> after 340/311694 |
| Temp directory cleanup (no .tmp* left) | True |
| Source deep-fuzz corpus preserved | True (hash ce49dddfda57a717... before/after) |
| Corpus path with space in short workspace: exit / child merge / working copy | exit 0; MERGE-OUTER success=True; failed marker=False; attr error=False; working copy 1519/1465214 -> 340/311694 |
| Nonexistent corpus failure: cargo-fuzz exit code | 0; failed marker=True |
| Minimized coverage vs source copy | cov 435..435 -> 435..435; ft 2073..2073 -> 2073..2073; pc_retained=True |

Path-handling findings: (1) staging the workspace, binary, artifact_prefix and temp directories under a short no-space path makes cargo-fuzz cmin work on the real zip_consistency target: child merge spawned and succeeded, working copy was replaced (1519 -> 340 files), temp directory cleaned up, source deep-fuzz corpus preserved, and coverage/features retained exactly (cov 435, ft 2073 before and after). (2) A corpus path containing a space also succeeded in that short workspace (no GetFileAttributesA error; MERGE-OUTER successful; working copy minimized), so the V0.2.4 failure was primarily caused by spaces in workspace-derived paths (artifact_prefix/binary/temp paths), not by the corpus argument alone in this configuration. (3) Exit-code propagation finding: cargo-fuzz 0.13.2 cmin exits 0 even when the libFuzzer merge child fails on a nonexistent corpus (it prints `Failed to minimize corpus: exit code: 1` but still returns Ok(())). Success must therefore also be validated by output/working-copy content and absence of the failure marker; the fallback `-merge=1` script checks merge exit code and output explicitly.

