#include <cstdint>
#include <cstdio>
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
uint8_t USER_COUNTERS[1] = {0xA5};
__attribute__((section(".data$__libfuzzer_extra_countzzz"), used, aligned(1)))
uint8_t STOP = 0;
int main(){
  printf("user=%p stop=%p diff=%lld\n",(void*)USER_COUNTERS,(void*)&STOP,(long long)(&STOP - USER_COUNTERS));
  return 0;
}
