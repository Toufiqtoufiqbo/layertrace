# V0.2.5 Deep-Fuzz Log Analysis

| Target | Executions | Init cov / ft | Final cov / ft | NEW lines | NEW lines by exec quartile (Q1/Q2/Q3/Q4) | Last NEW at % of run | Warnings |
|---|---:|---|---|---:|---|---:|---|
| pe | 1212700 | 765 / 3624 | 773 / 3672 | 21 | 5/10/3/3 | 71.8% | Failed to find function "__sanitizer_acquire_crash_state". x1; Failed to find function "__sanitizer_set_death_callback". x1; Failed to find function "__sanitizer_print_stack_trace". x1 |
| elf | 1652464 | 645 / 3196 | 660 / 3262 | 23 | 5/6/1/11 | 100% | Failed to find function "__sanitizer_acquire_crash_state". x1; Failed to find function "__sanitizer_set_death_callback". x1; Failed to find function "__sanitizer_print_stack_trace". x1 |
| macho | 1957440 | 476 / 2129 | 487 / 2170 | 16 | 5/4/6/1 | 97.4% | Failed to find function "__sanitizer_acquire_crash_state". x1; Failed to find function "__sanitizer_set_death_callback". x1; Failed to find function "__sanitizer_print_stack_trace". x1 |
| zip_consistency | 5214655 | 434 / 2051 | 435 / 2073 | 8 | 1/2/3/2 | 71.7% | Failed to find function "__sanitizer_acquire_crash_state". x1; Failed to find function "__sanitizer_set_death_callback". x1; Failed to find function "__sanitizer_print_stack_trace". x1 |
| layer-engine | 3437915 | 2190 / 11593 | 2284 / 12428 | 288 | 96/126/34/32 | 99.7% | Failed to find function "__sanitizer_acquire_crash_state". x1; Failed to find function "__sanitizer_set_death_callback". x1; Failed to find function "__sanitizer_print_stack_trace". x1 |
| report_parsing | 4517413 | 3530 / 6941 | 4280 / 9384 | 739 | 212/230/151/146 | 99.7% | Failed to find function "__sanitizer_acquire_crash_state". x1; Failed to find function "__sanitizer_set_death_callback". x1; Failed to find function "__sanitizer_print_stack_trace". x1 |
| graph | 2238721 | 6520 / 19402 | 7233 / 22531 | 886 | 274/286/172/154 | 99.5% | Failed to find function "__sanitizer_acquire_crash_state". x1; Failed to find function "__sanitizer_set_death_callback". x1; Failed to find function "__sanitizer_print_stack_trace". x1 |
