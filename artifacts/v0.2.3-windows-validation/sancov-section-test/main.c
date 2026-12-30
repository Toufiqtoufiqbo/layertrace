#include <stdint.h>
#include <stdio.h>
__attribute__((section(".SCOV$CM"), used, aligned(1))) uint8_t counters[16] = {1,2,3};
__attribute__((section(".SCOVP$M"), used, aligned(8))) uint64_t pcs[4] = {10,20,30,40};
extern uint64_t __start___sancov_cntrs, __start___sancov_pcs;
extern uint8_t __stop___sancov_cntrs, __stop___sancov_pcs;
int main(void) {
  printf("start_cntrs=%p stop_cntrs=%p counters=%p (start+8 delta=%lld) (stop-(counters+16)=%lld)\n",
    (void*)&__start___sancov_cntrs, (void*)&__stop___sancov_cntrs, (void*)counters,
    (long long)((char*)counters - ((char*)&__start___sancov_cntrs + 8)),
    (long long)((char*)&__stop___sancov_cntrs - ((char*)counters + 16)));
  printf("start_pcs=%p stop_pcs=%p pcs=%p (start+8 delta=%lld) (stop-(pcs+32)=%lld)\n",
    (void*)&__start___sancov_pcs, (void*)&__stop___sancov_pcs, (void*)pcs,
    (long long)((char*)pcs - ((char*)&__start___sancov_pcs + 8)),
    (long long)((char*)&__stop___sancov_pcs - ((char*)pcs + 32)));
  return 0;
}
