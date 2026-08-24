/* sf-shm 区布局 `[HEADER | 框架控制段 | 实验区]` 的 wire 定义 —— QEMU(建区、stamp HEADER)、
 * guest C 探针、host/guest 两侧 Rust 共用。
 *
 * !! 生成的文件,别手改 !!  真相源是 tools/sf/layout/src/lib.rs;
 * 重新生成:tools/sf/gen-headers.sh。smoke 的 trace-test 门重生成再 cmp。
 *
 * `*_OFF` = 字段在它所属段内的偏移。区总大小与各段 off/len 同时也走 HEADER 出境(区自描述),
 * 消费者先 map 一页读它们、再 map 全区。 */


#ifndef SF_SHM_WIRE_H
#define SF_SHM_WIRE_H

/* cbindgen 导不出字符串常量,memfd 名手写在 cbindgen-shm.toml 的 after_includes 里;
 * layout crate 一条单测把它钉在 Rust 侧的 MEMFD_NAME 上。 */
#define SF_SHM_MEMFD_NAME "sf-shm"


#define SF_SHM_PAGE 4096

/**
 * 固定 GPA + `memmap=` 挖的**恒定**窗口大小(镜像 sf/shm.h;区本身多大读 HEADER)。
 * guest cmdline `memmap=0x40000$0x10000000` —— 挖多少与区多大无关,故 cmdline 是字面常量。
 * 不放 RAM 顶端:那里被 `-initrd` 顶满,且 initrd 是 machine_done **之后**写的 ROM,会盖掉
 * 刚 stamp 的 HEADER(理由全文在 `sf/shm.h`)。
 */
#define SF_SHM_GPA 268435456

#define SF_SHM_MAX_SIZE 262144

#define SF_SHM_MAGIC 1397117010

#define SF_SHM_MAGIC_OFF 0

#define SF_SHM_TSC_KHZ_OFF 8

#define SF_SHM_SCALE_PPM_OFF 16

#define SF_SHM_SCALE_STR_OFF 20

#define SF_SHM_SCALE_STR_LEN 16

#define SF_SHM_SCALE_ONE_PPM 1000000

#define SF_SHM_TOTAL_OFF 36

#define SF_SHM_CTL_OFF_OFF 40

#define SF_SHM_CTL_LEN_OFF 44

#define SF_SHM_EXP_OFF_OFF 48

#define SF_SHM_EXP_LEN_OFF 52

#define SF_SHM_HEADER_LEN 64

/**
 * 框架控制段总字节 —— **固定值、非运行时旋钮**(区总大小才是旋钮)。段尾的 OFFER 描述符与
 * 实验字区都锚在它上面,已落盘的每个 base 的 HEADER 与实验区起点也是按它排的,所以这个数
 * 不动;段中段空着(大块数据走 OFFER 出境,不住控制段),代价是零 —— no_restore 页,只占 RAM。
 */
#define SF_SHM_CTL_LEN 16384

/**
 * 实验区起点(相对区首):三段**紧凑排列、段不页对齐**(只有整区页对齐,QEMU 的
 * `sf_shm_register` 执法),HEADER 与控制段都是定长,所以它也是常数。尺寸仍旧走 HEADER 出境,
 * 读了 HEADER 的消费者不受这条常数变动影响。实验层只拥有 `[EXP_OFF, EXP_OFF+exp_len)`。
 */
#define SF_SHM_EXP_OFF (SF_SHM_HEADER_LEN + SF_SHM_CTL_LEN)

#define SF_SHM_CTL_REQ_OFF 0

/**
 * 尾部为 OFFER 描述符保留的字节数(u64 VA + u32 len)。
 */
#define SF_SHM_CTL_OFFER_DESC_SIZE 12

/**
 * guest→host 的 OFFER 描述符(SF_CP_OFFER,research/archive/sf-arch/control-channel.md「大块数据出境」)。方向与
 * 上面 `CTL_REQ_OFF` 相反(那个是 host→guest,消费即清):这里 guest 每次发
 * OFFER 前自己覆写,host 只读,不套用消费即清(那条约定是给 host→guest 方向的,见
 * `research/archive/sf-arch/control-channel.md`)。dump 绕行的请求方额外在下发任务时清零这两个字段——guest 若
 * 从没 stage,消费侧读到 len=0 响亮地死,不会重放上一次的陈旧描述符(`sf/dump.c`)。
 *
 * **放在控制段尾部**:尾部偏移锚在 [`CTL_LEN`] 上(固定值、非运行时旋钮,故不必读 HEADER 的
 * `ctl_len`),中段内容来去都动不了它——错版组合(旧树配新 QEMU 或反过来)也对得上描述符位置。
 */
#define SF_SHM_CTL_OFFER_VA_OFF (SF_SHM_CTL_LEN - SF_SHM_CTL_OFFER_DESC_SIZE)

#define SF_SHM_CTL_OFFER_LEN_OFF (SF_SHM_CTL_LEN - 4)

/**
 * 控制字取值:把各进程过滤后的 `/proc/<pid>/maps` 拼好、以 OFFER 交出(dump 绕行)。
 */
#define SF_SHM_CTL_REQ_MAPS 1

/**
 * 控制字取值:跑 host 暂存的那条命令,把它的 stdout 以 OFFER 交出(exec 绕行)。
 */
#define SF_SHM_CTL_REQ_EXEC 2

/**
 * **exec 绕行字段**(`research/archive/sf-arch/control-channel.md`「exec 绕行」;镜像 `sf/shm.h` 的
 * `SF_SHM_CTL_EXEC_*`)。住控制段**中段**——maps payload 腾出来的那 12 KB——**刻意不坐退役的
 * 偏移 4/8**(那两处要让陈旧读者继续读到零,而不是读到一个活字段)。与尾部字段不同,中段没有
 * 锚定保证;整段的归拢与自描述留给 roadmap I.11。
 *
 * 方向是混的,这没问题——OFFER 描述符早已在本段立过 guest→host 的先例:
 * `CAP`/`RC` 由 guest 写、host 读;`CMDLEN`/`CMD` 由 host 写、guest 读。
 *
 * `CAP` 是**能力字不是请求字**:guest 的框架服务每次服务边界都盖一次,好让 host 分得清
 * 「这棵树的 guest 认识 exec」与「这棵树比 exec 老」。之所以反复盖而不是写一次,是因为
 * `sf_cold_rebuild_shm` 把整个控制段清零(与实验字区「0 = 未设置」同源)。**host 读到 0 并不
 * 证明 guest 太老**(也可能只是还没走到过边界);真正承重的是 host 硬判第一帧,见设计文档
 * 「老树上发 exec 会静默失败」。
 */
#define SF_SHM_CTL_EXEC_CAP_OFF 64

#define SF_SHM_CTL_EXEC_CAP_V1 1

/**
 * u32(按 i32 LE 解):命令退出码;被信号杀则记 128+signo(照 shell 惯例)。
 */
#define SF_SHM_CTL_EXEC_RC_OFF 68

#define SF_SHM_CTL_EXEC_CMDLEN_OFF 72

#define SF_SHM_CTL_EXEC_CMD_OFF 76

#define SF_SHM_CTL_EXEC_CMD_MAX 4096

/**
 * **实验字区**:控制段尾部、OFFER 描述符之前的一块匿名保留区,整块划给实验层放 host→guest
 * 的 u32 字(探针控制字之类)。框架划地、提供 [`Shm::read_ctl_u32`] 与 host 侧
 * `sf_controller::Shm::write_ctl_u32` 两个原语,**不解释内容** —— 里面有几个字、哪个字在哪、
 * 叫什么、怎么编码,全归实验层(race-loop 的那份在 `tools/exp/race-loop/common` 的 `ctl` 模块)。
 * 从前每来一个探针就在这里加一个带名字的常量,ABI 随实验批次生长,正是这块区要消掉的形状。
 *
 * 切法照抄 OFFER 描述符那条先例:**尾部偏移锚在控制段总长上**,中段内容来去都动不了它,
 * 错版组合(旧树配新 QEMU 或反过来)也对得上位置。实验字自尾向前排,新增字往前长,已有字
 * 的偏移永不挪动。
 *
 * 实验层可依赖的两条契约:
 *  - **不消费即清**:框架读都不读,更不会替谁清零;要不要"读了就作废"由实验线自己实现。
 *  - **cold-start 清零重建**:`sf_cold_rebuild_shm` 把整个控制段清零 ⇒ 全零是每次冷启的初态,
 *    故实验层的编码必须让 0 有"未设置"的含义。
 */
#define SF_SHM_CTL_EXP_END SF_SHM_CTL_OFFER_VA_OFF

/**
 * 实验字区长度。
 */
#define SF_SHM_CTL_EXP_LEN 32

/**
 * 实验字区首(相对控制段首)。
 */
#define SF_SHM_CTL_EXP_OFF (SF_SHM_CTL_EXP_END - SF_SHM_CTL_EXP_LEN)

#define SF_SHM_EXP_INPUT_OFF 0

#define SF_SHM_EXP_OUTPUT_OFF 2048

#endif  /* SF_SHM_WIRE_H */
