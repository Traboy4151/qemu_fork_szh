/* CHECKPOINT 通道的命令字 —— guest→host 那一发 outl 的 eax(命令)与 ebx(参数)取值。
 *
 * !! 生成的文件,别手改 !!  真相源是 tools/sf/layout/src/cp.rs;
 * 重新生成:tools/sf/gen-headers.sh。smoke 的 trace-test 门重生成再 cmp。 */


#ifndef SF_CP_WIRE_H
#define SF_CP_WIRE_H

/**
 * fw_cfg 的 0x510-0x51b 之后的空闲 I/O 口;microvm/pc 上无人用。
 */
#define SF_CP_PORT 1312

/**
 * 只要一个边界(channel 模式),不存不恢复。
 */
#define SF_CP_NOP 0

#define SF_CP_SNAPSHOT 1

#define SF_CP_RESTORE 2

/**
 * guest 干完了:QEMU 跑 exit hook 后 `exit(ebx)`。
 */
#define SF_CP_EXIT 3

/**
 * 「(VA,len) 写好了框架控制段,来读」—— 大块数据出境。发完裸 continue 正常收尾,不像 EXIT
 * 那样调用点不可达。
 */
#define SF_CP_OFFER 5

#endif  /* SF_CP_WIRE_H */
