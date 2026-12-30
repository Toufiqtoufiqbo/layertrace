# V0.3.3 Compiler Diversity Evidence

Built variants: **16**; origin groups: **1** (all variants same origin); possible pairs: **120**.

## Installed Tool Discovery

| Tool | Found | Path | Version |
|---|---|---|---|
| gcc | True | C:\Users\Rahim\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\gcc.exe | gcc.exe (MinGW-W64 x86_64-ucrt-posix-seh, built by Brecht Sanders, r3) 16.2.0 |
| g++ | True | C:\Users\Rahim\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\g++.exe | g++.exe (MinGW-W64 x86_64-ucrt-posix-seh, built by Brecht Sanders, r3) 16.2.0 |
| clang | False |  |  |
| clang++ | False |  |  |
| cl | False |  |  |
| zig | False |  |  |
| ld | True | C:\Users\Rahim\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\ld.exe | GNU ld (Binutils for MinGW-W64 x86_64, built by Brecht Sanders, r3) 2.47.20260726 |
| ld.lld | False |  |  |
| ld.gold | False |  |  |
| strip | True | C:\Users\Rahim\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\strip.exe | GNU strip (Binutils for MinGW-W64 x86_64, built by Brecht Sanders, r3) 2.47.20260726 |
| objcopy | True | C:\Users\Rahim\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\objcopy.exe | GNU objcopy (Binutils for MinGW-W64 x86_64, built by Brecht Sanders, r3) 2.47.20260726 |
| ar | True | C:\Users\Rahim\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\ar.exe | GNU ar (Binutils for MinGW-W64 x86_64, built by Brecht Sanders, r3) 2.47.20260726 |
| rustc | True | C:\Users\Rahim\.cargo\bin\rustc.exe | rustc 1.100.1 (20ddd0171 2026-11-25) |
| cargo | True | C:\Users\Rahim\.cargo\bin\cargo.exe | cargo 1.100.1 (3acc79c0c 2026-11-05) |

## Built Variants

| Variant | Category | Driver/Family | Flags | Stripped | Bytes | SHA-256 |
|---|---|---|---|---|---:|---|
| gcc_o0_debug_unstripped | flag_debug_variant | gcc / GCC 16.2.0 | -O0 -g | False | 70470 | e9500f0122ec96adf0cf0ce1d900f51f8c1e7af8b29f43b0fd9ad12fe3880bde |
| gcc_o0_release_unstripped | flag_release_variant | gcc / GCC 16.2.0 | -O0 | False | 64918 | c267d519d5b01f2980b090def9d8ccc32743e8c3c2633b2e3110bd2cd98d1efc |
| gcc_o1_debug_unstripped | flag_debug_variant | gcc / GCC 16.2.0 | -O1 -g | False | 71989 | 280f9c9c7e3ed0e6ce5dbd4aee30ef57193d78933d0bf44f690b77ad7bc25033 |
| gcc_o1_release_unstripped | flag_release_variant | gcc / GCC 16.2.0 | -O1 | False | 63705 | 1851ae1b61f22daf9201be81896d4fb298dd18223723a5fb982e5290ffa69396 |
| gcc_o2_debug_unstripped | flag_debug_variant | gcc / GCC 16.2.0 | -O2 -g | False | 73640 | 92fdd049dc31069053184c8f1d720a5038c0dc74ba3360e86b6e79d2dbcad0fb |
| gcc_o2_release_unstripped | flag_release_variant | gcc / GCC 16.2.0 | -O2 | False | 64844 | 79a907c16bf74c778f7b9e27ce1544848650d097fa31b6f3fc1258761f5b49f8 |
| gcc_os_debug_unstripped | flag_debug_variant | gcc / GCC 16.2.0 | -Os -g | False | 71592 | 31e1f496a30ce385a5c548f405b8eac6b838652737026d3d929cebf5e1f4e770 |
| gcc_os_release_unstripped | flag_release_variant | gcc / GCC 16.2.0 | -Os | False | 63308 | 1c672e83dfa3063da926bf6f90021772c62ce5699064a5b0bf3e0f27c36d3e93 |
| gcc_o2_release_stripped | strip_variant | gcc / GCC 16.2.0 | -O2 | True | 23054 | 6c43051afb81b48fe0a3058042a2fd65c01fb495ecda6b8edcf3b6cc00375c73 |
| gcc_os_release_stripped | strip_variant | gcc / GCC 16.2.0 | -Os | True | 21518 | 1e8aebaa1d10d22076a5b74a78259019c76e13eb8abeaa6b1aded853bc3eab59 |
| gcc_o2_release_gc_sections | linker_option_variant | gcc / GCC 16.2.0 | -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections | False | 59630 | f8ce02d4f7b33d7a0ad10a886c5a87981c7443b085cf33ac1e4e31b6b7123e14 |
| gcc_o2_release_no_pie | linker_option_variant | gcc / GCC 16.2.0 | -O2 -fno-pie -no-pie | False | 64844 | 9ff4c965798064fcab925728d72b7fb755d546164b1fa136c035928308e36df4 |
| gcc_o2_release_lto | linker_option_variant | gcc / GCC 16.2.0 | -O2 -flto | False | 63987 | 79a9456da0ac8825db8a24532beca7e90a0f114ccaeafaf4796abeb0d51e2d39 |
| gcc_o2_release_static | linker_option_variant | gcc / GCC 16.2.0 | -O2 -static | False | 64844 | cb9b996520601a03cf71925f2f3a6ac0c064c02cda5cdc2095f181f0af072d85 |
| gxx_o2_release_cpp_driver | driver_language_variant | g++ / GCC 16.2.0 | -O2 | False | 64891 | 2f53035b83d9b467e41a3a8453b3b2fbe0b160cf49657c45fa0f1fe520cf1b5d |
| gxx_os_release_cpp_driver_stripped | driver_language_variant | g++ / GCC 16.2.0 | -Os | True | 21518 | 27b278a5d31fb32769475d2b789444db226cfe9cd3f71efba99b430f4b10afcf |

## Engine Evaluation

```json
{
    "complete_exit_code":  0,
    "complete_elapsed_ms":  148.399,
    "indexed_exit_code":  0,
    "indexed_elapsed_ms":  109.581,
    "complete_result_file":  "compiler-diversity/complete-result.json",
    "indexed_result_file":  "compiler-diversity/indexed-result.json",
    "note":  "Existing engine CLI invoked on project-authored controlled builds. No binary under test was executed by the harness.",
    "complete":  {
                     "entries":  16,
                     "possible_comparable_pairs":  120,
                     "candidate_pairs_available":  120,
                     "pairs_evaluated_in_batch":  120,
                     "total_matches":  120,
                     "matches_returned":  120,
                     "complete_search":  true,
                     "search_status":  "COMPLETE"
                 },
    "indexed":  {
                    "entries":  16,
                    "possible_comparable_pairs":  120,
                    "candidate_pairs_available":  27,
                    "pairs_evaluated_in_batch":  27,
                    "pairs_skipped_by_candidate_filter":  93,
                    "candidate_filter_reduction":  0.775,
                    "matching_pairs":  27,
                    "matches_returned":  27,
                    "complete_search":  true,
                    "search_status":  "COMPLETE",
                    "candidate_filter_version":  "layertrace.candidate-filter.v2"
                },
    "same_origin_recall":  {
                               "complete_pair_count":  120,
                               "indexed_candidate_pair_count":  27,
                               "candidate_pair_recall":  0.225,
                               "positive_ge_0_50_total":  91,
                               "positive_ge_0_50_candidates":  27,
                               "positive_ge_0_50_recall":  0.296703,
                               "high_ge_0_75_total":  38,
                               "high_ge_0_75_candidates":  12,
                               "high_ge_0_75_recall":  0.315789,
                               "skipped_pairs":  93,
                               "skipped_positive_ge_0_50":  64,
                               "skipped_high_ge_0_75":  26,
                               "max_skipped_score":  0.789937,
                               "note":  "All built variants are same_origin_variant members of one origin group; recall is computed over every possible built pair and over score thresholds descriptively (candidate-filter v2 is not a \u003e=0.50 guarantee)."
                           },
    "score_distribution":  {
                               "min":  0.455157,
                               "max":  0.985294,
                               "mean":  0.641615,
                               "exact_identical_pairs":  0,
                               "below_0_50_pairs":  29,
                               "at_least_0_50_pairs":  91,
                               "at_least_0_75_pairs":  38
                           },
    "lowest_scoring_pairs":  [
                                 {
                                     "pair":  "gcc_o2_release_stripped.exe|gcc_os_debug_unstripped.exe",
                                     "overall_score":  0.455157,
                                     "comparison_id":  "sim-a8ec33d741da54b50f140acc391c0198e5a551531b54f6e2ee07ec6ab9060191",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o2_debug_unstripped.exe|gcc_os_release_stripped.exe",
                                     "overall_score":  0.455991,
                                     "comparison_id":  "sim-4212f98c0c571a5c9c5f375b1a348e7025e0df358132eb38ab072d5c2838fe51",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o2_debug_unstripped.exe|gxx_os_release_cpp_driver_stripped.exe",
                                     "overall_score":  0.455991,
                                     "comparison_id":  "sim-c40a5f932b878025852f5350331c6716000f2536f25ccfd1b6ad17322e6737ed",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o1_debug_unstripped.exe|gcc_o2_release_stripped.exe",
                                     "overall_score":  0.456883,
                                     "comparison_id":  "sim-a8ad6399269cee64fe70ca687552253700197c5d58d805b09b3c68649daae664",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o0_debug_unstripped.exe|gcc_os_release_stripped.exe",
                                     "overall_score":  0.464304,
                                     "comparison_id":  "sim-c4a346483692b9a05deb27cc3612b0204ea514badfe2555141db72e6b4576b48",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o0_debug_unstripped.exe|gxx_os_release_cpp_driver_stripped.exe",
                                     "overall_score":  0.464304,
                                     "comparison_id":  "sim-25cc79db0908f0b129e0a6297b5a9e8c80cb3fe2036af533fdb04233bb0e1eca",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o0_debug_unstripped.exe|gcc_o2_release_stripped.exe",
                                     "overall_score":  0.464791,
                                     "comparison_id":  "sim-3d2294b03d6dc6254f5b8fd6563a3df0efc7a2c5739cdaab239583f00e6eda38",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o1_debug_unstripped.exe|gcc_os_release_stripped.exe",
                                     "overall_score":  0.466281,
                                     "comparison_id":  "sim-476457ae929ecf6aa9975a425c8f657c2ce3607b0595f94215525da771c831ff",
                                     "exact_identical":  false
                                 }
                             ],
    "skipped_pairs_detail":  [
                                 {
                                     "pair":  "gcc_o2_release_gc_sections.exe|gcc_o2_release_unstripped.exe",
                                     "overall_score":  0.789937,
                                     "comparison_id":  "sim-261285d85f6c00bfe779c764c45549dcc6ce3857a2eba7c26651729b8ba9d4ff",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o2_release_gc_sections.exe|gxx_o2_release_cpp_driver.exe",
                                     "overall_score":  0.789937,
                                     "comparison_id":  "sim-3a5c4bced3840cd37da988a8d25cc2d10d9fa0ca48a4ad4fb5ce128a96fde4fe",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o2_release_gc_sections.exe|gcc_o2_release_static.exe",
                                     "overall_score":  0.789937,
                                     "comparison_id":  "sim-2f1fb59b84eab5cf497d6f46122f146540c1b4f9e99af5eda0e157af8fd84219",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o2_release_gc_sections.exe|gcc_o2_release_no_pie.exe",
                                     "overall_score":  0.789937,
                                     "comparison_id":  "sim-132fcf17a9ddf5ced974ba46dd8f0d42c5600e664c78d4749f99069c9daf8aed",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o2_release_lto.exe|gcc_o2_release_unstripped.exe",
                                     "overall_score":  0.789937,
                                     "comparison_id":  "sim-45cfc9b9a7419d3d80a29b9a54f861e216d80d95cbc13de6df33680143927963",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o2_release_lto.exe|gxx_o2_release_cpp_driver.exe",
                                     "overall_score":  0.789937,
                                     "comparison_id":  "sim-8d4b5462df5ecdfddfca8c303ac4acd151d435d2b89bba448ee6941ac9d25b9b",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o2_release_lto.exe|gcc_o2_release_static.exe",
                                     "overall_score":  0.789937,
                                     "comparison_id":  "sim-f72a64c6e30497d76e23c074d9642d5954ca1015bf7201420577229ef13dbdba",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o2_release_lto.exe|gcc_o2_release_no_pie.exe",
                                     "overall_score":  0.789937,
                                     "comparison_id":  "sim-b049b1852fbe44be933336ac183b16217f208ce7025f6e63f121f15305876c93",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o0_release_unstripped.exe|gcc_o2_release_no_pie.exe",
                                     "overall_score":  0.775134,
                                     "comparison_id":  "sim-9c96747534a9d303810e5c5e677106b58747eaabc75555a69cf323249ee8a15d",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o0_release_unstripped.exe|gcc_o2_release_static.exe",
                                     "overall_score":  0.775134,
                                     "comparison_id":  "sim-b8d6bce7277d6da8eb5f7f2270f597073611108f67b84220786b33356f4c00af",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o0_release_unstripped.exe|gcc_o2_release_unstripped.exe",
                                     "overall_score":  0.775134,
                                     "comparison_id":  "sim-ea479d122305054e7b94388cd62429b850886513ceed369e5e6d3d1bc816cb85",
                                     "exact_identical":  false
                                 },
                                 {
                                     "pair":  "gcc_o1_release_unstripped.exe|gcc_o2_release_lto.exe",
                                     "overall_score":  0.775134,
                                     "comparison_id":  "sim-e208340b37bb7eff1eed26899ab7dda9da2bd877852804e27b9bd78a9a5eacbd",
                                     "exact_identical":  false
                                 }
                             ]
}
```

## Gap and Limitations

- clang/clang++/cl (MSVC)/zig were not found. Only GCC 16.2.0 is installed. Compiler-family/version diversity is therefore an open gap and is not fabricated.
- No second compiler family/version or alternative linker is installed; cross-compiler-family/version diversity is NOT VERIFIED.
- All variants originate from one project-authored source and belong to a single origin group; flag/strip/driver/linker-option variants are not compiler-family diversity.
- Built binaries are controlled synthetic test fixtures, not real-corpus samples and not an evaluation of real-world compiler diversity.
- Engine thresholds/ranking are descriptive on one Windows host; timings include process startup and filesystem cache effects.
