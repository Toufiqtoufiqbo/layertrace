#include <stdint.h>
#include <stdio.h>
__attribute__((section(".SCOV$CM"), used, aligned(1))) uint8_t counters[17] = {1};
__attribute__((section(".SCOVP$M"), used, aligned(8))) uint64_t pcs[2] = {10,20};
extern uint64_t __start___sancov_cntrs, __start___sancov_pcs;
extern uint8_t __stop___sancov_cntrs, __stop___sancov_pcs;
int main(void) {
  printf("cntrs: cnt-start8=%lld stop-(cnt+17)=%lld\n",
    (long long)((char*)counters - ((char*)&__start___sancov_cntrs + 8)),
    (long long)((char*)&__stop___sancov_cntrs - ((char*)counters + 17)));
  printf("pcs: pcs-start8=%lld stop-(pcs+16)=%lld\n",
    (long long)((char*)pcs - ((char*)&__start___sancov_pcs + 8)),
    (long long)((char*)&__stop___sancov_pcs - ((char*)pcs + 16)));
  return 0;
}
