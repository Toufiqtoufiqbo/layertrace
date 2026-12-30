.section .SCOV$CA,"dr"
.globl __start___sancov_cntrs
.p2align 3
__start___sancov_cntrs:
  .quad 0
.section .SCOV$CZ,"dr"
.globl __stop___sancov_cntrs
__stop___sancov_cntrs:
  .byte 0
.section .SCOVP$A,"dr"
.globl __start___sancov_pcs
.p2align 3
__start___sancov_pcs:
  .quad 0
.section .SCOVP$Z,"dr"
.globl __stop___sancov_pcs
__stop___sancov_pcs:
  .byte 0
