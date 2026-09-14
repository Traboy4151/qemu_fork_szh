/* sf-shm 窗口按回滚语义切成持久段(pers)/ 临时段(temp)、各再分引擎半与实验半的 wire
 * 定义 —— QEMU(建段、stamp 布局描述)、guest C 探针、host/guest 两侧 Rust 共用。
 *
 * !! 生成的文件,别手改 !!  真相源是 tools/sf/layout/src/lib.rs;
 * 重新生成:tools/sf/gen-headers.sh。smoke 的 trace-test 门重生成再 cmp。
 *
 * `PERS_*` / `TEMP_*` 的段边界相对窗口首,段内字段偏移相对各自段首,全部是编译期常量。
 * 布局描述里那两对指针只给实验层查表用(相对各自段首),引擎自己不查。 */


#ifndef SF_SHM_WIRE_H
#define SF_SHM_WIRE_H

/* cbindgen 导不出字符串常量,两个 memfd 名手写在 cbindgen-shm.toml 的 after_includes 里;
 * layout crate 一条单测把它们钉在 Rust 侧的 MEMFD_PERS_NAME / MEMFD_TEMP_NAME 上。 */
#define SF_SHM_MEMFD_PERS_NAME "sf-shm-pers"
#define SF_SHM_MEMFD_TEMP_NAME "sf-shm-temp"


#define SF_SHM_PAGE 4096

/**
 * 固定 GPA + `memmap=` 挖的窗口大小。guest cmdline `memmap=0x400000$0x10000000`。
 * 不放 RAM 顶端:那里被 `-initrd` 顶满,且 initrd 是 machine_done **之后**写的 ROM,会盖掉
 * 刚 stamp 的布局描述(理由全文在 `sf/shm.h`)。
 */
#define SF_SHM_GPA 268435456

#define SF_SHM_MAX_SIZE 4194304

/**
 * 持久段:窗口前半,从偏移 0 起。随快照回滚,不被脏页追踪排除。
 */
#define SF_SHM_PERS_OFF 0

#define SF_SHM_PERS_LEN (SF_SHM_MAX_SIZE / 2)

/**
 * 临时段:窗口后半。脏页追踪的排除范围恰好就是它。
 */
#define SF_SHM_TEMP_OFF (SF_SHM_PERS_OFF + SF_SHM_PERS_LEN)

#define SF_SHM_TEMP_LEN (SF_SHM_MAX_SIZE - SF_SHM_PERS_LEN)

/**
 * 布局描述的 magic:QEMU 已 stamp 的证明,读侧不符即 host 漏配。
 */
#define SF_SHM_MAGIC 1397117010

/**
 * 布局版本。引擎字段偏移一动就 +1 —— 老常量读新布局「不崩只给错数」的唯一堵法。
 */
#define SF_SHM_VER 1

#define SF_SHM_MAGIC_OFF 0

#define SF_SHM_VER_OFF 4

#define SF_SHM_PERS_EXP_OFF_OFF 8

#define SF_SHM_PERS_EXP_LEN_OFF 12

#define SF_SHM_TEMP_EXP_OFF_OFF 16

#define SF_SHM_TEMP_EXP_LEN_OFF 20

/**
 * 布局描述总字节;引擎自述紧随其后。
 */
#define SF_SHM_DESC_LEN 24

/**
 * exec 能力字(guest 写:0=未知,否则版本号)。住持久段是因为它是 guest 的**自述**——
 * 「那个快照里的 guest 有什么能力」,跟快照走:guest 开局盖一次就烘进每个快照,restore 与
 * cold-start 都自动带回来。
 */
#define SF_SHM_EXEC_CAP_OFF SF_SHM_DESC_LEN

#define SF_SHM_EXEC_CAP_V1 1

/**
 * 持久实验区首(相对持久段首):引擎区之后**页对齐**起。
 */
#define SF_SHM_PERS_EXP_OFF SF_SHM_PAGE

#define SF_SHM_PERS_EXP_LEN (SF_SHM_PERS_LEN - SF_SHM_PERS_EXP_OFF)

/**
 * 运行参数:这一趟的真实时钟频率与倍率(QEMU 单方面写)。
 */
#define SF_SHM_TSC_KHZ_OFF 0

#define SF_SHM_SCALE_PPM_OFF 8

#define SF_SHM_SCALE_STR_OFF 12

#define SF_SHM_SCALE_STR_LEN 16

#define SF_SHM_SCALE_ONE_PPM 1000000

/**
 * 下一个快照 id(peek):引擎在每次放行 guest 前写这里,值 = guest 接下来调 `snapshot()`
 * 会拿到的那个节点 id(树还没建时 = 根 id 0)。guest 据它在**拍快照之前**就知道自己要写进
 * 哪个 id —— 快照返回值只在返回处才有,而 branch 表要在进快照前就填好。
 */
#define SF_SHM_NEXT_ID_OFF 28

/**
 * 任务字(引擎→guest 一条待办),**消费即清**(读到就清零,否则下次 restore 回同一站点会
 * 再看见它、再做一遍)。住临时段:它是待办指令不是状态,跟快照走就会被重做。
 */
#define SF_SHM_REQ_OFF 32

/**
 * 任务字取值:把各进程过滤后的 `/proc/<pid>/maps` 拼好、以 OFFER 交出(dump 绕行)。
 */
#define SF_SHM_REQ_MAPS 1

/**
 * 任务字取值:跑 host 暂存的那条命令,把它的 stdout 以 OFFER 交出(exec 绕行)。
 */
#define SF_SHM_REQ_EXEC 2

/**
 * guest→host 的 OFFER 描述符:guest 每次发 OFFER 前自己覆写,host 只读,**不套用消费即清**
 * (那条约定是给 host→guest 方向的)。dump/exec 绕行的请求方在下发任务时清零这两个字段 ——
 * guest 若从没 stage,消费侧读到 len=0 响亮地死,不会重放上一次的陈旧描述符(`sf/dump.c`)。
 */
#define SF_SHM_OFFER_VA_OFF 40

#define SF_SHM_OFFER_LEN_OFF 48

/**
 * exec 绕行字段。方向是混的:`RC` 由 guest 写、host 读;`CMDLEN`/`CMD` 由 host 写、guest 读。
 * 全在临时段:命令与命令长是本次请求的输入,退出码是本次请求的输出(且要活过绕行的收尾
 * restore)。
 *
 * u32(按 i32 LE 解):命令退出码;被信号杀则记 128+signo(照 shell 惯例)。
 */
#define SF_SHM_EXEC_RC_OFF 52

#define SF_SHM_EXEC_CMDLEN_OFF 56

#define SF_SHM_EXEC_CMD_OFF 64

#define SF_SHM_EXEC_CMD_MAX 4096

/**
 * 埋点(`sf_guest::core::mark`)的总开关:QEMU 在 arm 时按配置键 `perf.mark` 写一次,guest 只读;
 * 0 = `mark` 就地返回、不陷出。住临时段:它是这一趟的运行参数,跟快照走会被 restore 回快照那一刻的值。
 */
#define SF_SHM_MARK_ON_OFF 4160

/**
 * 埋点陷出前 guest 写的自己的 `CLOCK_MONOTONIC`(ns);引擎原样打进 `sf-mark:` 行,不换算。
 */
#define SF_SHM_MARK_GCLOCK_OFF 4168

/**
 * 临时实验区首(相对临时段首):引擎区之后**页对齐**起。命令区占掉第一页尾巴,所以起在第
 * 二页之后。
 */
#define SF_SHM_TEMP_EXP_OFF (2 * SF_SHM_PAGE)

#define SF_SHM_TEMP_EXP_LEN (SF_SHM_TEMP_LEN - SF_SHM_TEMP_EXP_OFF)

#define SF_SHM_EXP_INPUT_OFF 0

#define SF_SHM_EXP_OUTPUT_OFF 2048

#endif  /* SF_SHM_WIRE_H */
