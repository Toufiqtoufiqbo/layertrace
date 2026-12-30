#include <cstdint>
#include <cstdio>
__attribute__((section("libfuzzer_extra_counters"), used, aligned(1)))
uint8_t USER_COUNTERS[1] = {0xA5};
extern "C" uint8_t __start_libfuzzer_extra_counters[];
extern "C" uint8_t __stop_libfuzzer_extra_counters[];
int main(){
  printf("start=%p user=%p stop=%p diff=%lld\n",(void*)__start_libfuzzer_extra_counters,(void*)USER_COUNTERS,(void*)__stop_libfuzzer_extra_counters,(long long)(__stop_libfuzzer_extra_counters - USER_COUNTERS));
  return 0;
}
