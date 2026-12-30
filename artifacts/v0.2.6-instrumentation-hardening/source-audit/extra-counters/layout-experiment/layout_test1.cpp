#include <cstdint>
#include <cstdio>
#include <windows.h>
__attribute__((aligned(16), section(".data$__libfuzzer_extra_countaaa"), used))
uint8_t __start___libfuzzer_extra_counters[16] = {0};
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
uint8_t USER_COUNTERS[1] = {0xA5};
__attribute__((aligned(1), section(".data$__libfuzzer_extra_countzzz"), used))
uint8_t __stop___libfuzzer_extra_counters = 0;
__attribute__((section(".data$__libfuzzer_extra_countzzz_sentinel"), used, aligned(1)))
uint8_t AFTER[16] = {0x5A};
int main(){
  printf("start=%p user=%p stop=%p after=%p d_user_stop=%lld d_start_user=%lld\n",
    (void*)__start___libfuzzer_extra_counters, (void*)USER_COUNTERS, (void*)&__stop___libfuzzer_extra_counters, (void*)AFTER,
    (long long)((uint8_t*)&__stop___libfuzzer_extra_counters - USER_COUNTERS),
    (long long)(USER_COUNTERS - (uint8_t*)__start___libfuzzer_extra_counters));
  return 0;
}
