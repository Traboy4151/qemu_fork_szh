/* 窗口表(SFWTAB7)与联合表(SFUTAB3)的 wire 定义 —— 生成器、KVM、QEMU 三方共用。
 *
 * !! 生成的文件,别手改 !!  真相源是 tools/sf/wire/src/lib.rs;
 * 重新生成:tools/sf/wire/gen-header.sh。smoke 的 trace-test 门重生成再 cmp。
 *
 * 这里只有数字(常量、枚举、结构体布局)。SF_WT_OFF(e) 那类提取宏 cbindgen 出不了,
 * 消费侧各写各的,但一律用下面导出的位移与掩码常量写。 */


#ifndef SF_WTAB_H
#define SF_WTAB_H

/* cbindgen 导不出字节串常量,两个 magic 手写在 cbindgen.toml 的 after_includes 里;
 * wire crate 各有一条单测把它钉在 Rust 侧的 MAGIC / UTAB_MAGIC 上。 */
#define SF_WT_MAGIC "SFWTAB7\0"
#define SF_UTAB_MAGIC "SFUTAB3\0"


/**
 * 表头字节数(magic 8 + 68)。
 */
#define SF_WT_HDR_BYTES 76

/**
 * 表头里 `total_len` 字段的偏移 —— 九个段偏移的最后一个。QEMU 只解这一个字段(它把整张
 * 表原样搬进联合体,别的全交给 `sf_wtab_validate()` 复算)。
 */
#define SF_WT_HDR_TOTAL_OFF 72

/**
 * 条目 `off` 字段的坐标系:页 = `text_start + p * 4096`。
 */
#define SF_WT_PAGE_SHIFT 12

#define SF_WT_PAGE (1 << SF_WT_PAGE_SHIFT)

/**
 * 一条 L1 位覆盖的 L2 字节数 = 一条 cache line。
 */
#define SF_WT_L2_LINE 64

/**
 * 一条 L2 线 = 64 B × 8 位 = 512 granule ⇒ L1 位号 = granule >> 9。
 */
#define SF_WT_L1_SHIFT 9

/**
 * 两个平面各自的 granule 档位 = `1 << shift` 字节,取值域两侧都封死。
 */
#define SF_WT_GRAN_SHIFT_MIN 4

#define SF_WT_GRAN_SHIFT_MAX 12

/**
 * `off` 占低 12 位 —— 于是「同一页内条目按 off 升序」= 「掩码后的 u32 升序」,页内扫描直接
 * 比 `ent & SF_WT_OFF_MASK`。
 */
#define SF_WT_OFF_MASK 4095

#define SF_WT_LEN_SHIFT 12

#define SF_WT_LEN_MASK 127

/**
 * 窗口宽度 1..127;超了拆成多条连续区间。
 */
#define SF_WT_MAX_LEN 127

#define SF_WT_KIND_SHIFT 19

#define SF_WT_KIND_MASK 7

#define SF_WT_MID_SHIFT 22

/**
 * **载荷 9 位,连成一段,含义按 kind 定**:序言的切点、无帧的 delta/8、`REGS` 的补码偏移、
 * `STOP` 的(子码 + 配方 id)、`FRAMELESS_ESC` 的副表下标。
 *
 * 之所以是 9 位而不是 6:这 9 位本来就在(旧布局里 `FRAMELESS_ESC` 的下标 = split 六位 +
 * bit 29..31),只是劈成两段、别的 kind 够不着。连成一段之后 `STOP` 的配方 id 有 7 位
 * (128 条),无帧 delta 到 4088 B —— 两条限制一起没了。
 */
#define SF_WT_SPLIT_SHIFT 23

#define SF_WT_SPLIT_MASK 511

#define SF_WT_MAX_SPLIT 511

#define SF_WT_MAX_ESC_ID 511

#define SF_WT_STOP_SUB_MASK 3

#define SF_WT_STOP_RECIPE_SHIFT 2

#define SF_WT_MAX_RECIPE_ID 127

/**
 * 该 module 保证 r14 恒 = 当前 g 指针。**配方 base 取 r14 只许带章的表发** —— 无章时 r14
 * 是普通通用寄存器,照它取数链读出来的是合法地址上的垃圾。带章即蕴含至少一段 Go 域。
 */
#define SF_WT_FLAG_R14_G (1 << 0)

#define SF_WT_FLAG_ALL SF_WT_FLAG_R14_G

/**
 * 一条配方记录的字节数。
 */
#define SF_WT_REC_BYTES 16

/**
 * 取数链最多跳几次。
 */
#define SF_WT_MAX_HOPS 2

/**
 * 配方表条数上限 —— `STOP` 条目里的配方 id 占 7 位。
 *
 * ponytail: eh 前端出的配方有三十几种,而它们全是同一族(`CFA = p + Δ`、`pc' = [CFA−8]`、
 * `bp'` 三选一),用这条能表达两跳任意偏移的 16 B 记录装它是表达力过剩。给这一族单独一个
 * kind + 更小的副表能省几百字节,**现在不做**:容量已经够(现宇宙最大 42 条),两族也没互相
 * 挤(Go 表只用 11 条)。等 eh 族真挤到 Go 头上再拆。
 */
#define SF_WT_MAX_RECIPES 128

/**
 * ESC 副表条数上限 —— 下标 9 位。
 */
#define SF_WT_MAX_ESC 512

/**
 * x86-64 DWARF 寄存器号。`base` 取值域整 16 个都合法,所以「mode 0 不读这个字段」只能靠
 * 「mode 0 恒存 0」这条规范化约定表达,装载期照它执法。
 */
#define SF_WT_REG_RBP 6

#define SF_WT_REG_RSP 7

#define SF_WT_REG_R10 10

#define SF_WT_REG_R14 14

#define SF_WT_REG_MAX 16

/**
 * `term` 的三个位:置位 = 该字段取「值 = 链尾 + 偏移」,清位 = deref「[链尾 + 偏移]」。
 */
#define SF_WT_TERM_SP 1

#define SF_WT_TERM_PC 2

#define SF_WT_TERM_BP 4

#define SF_WT_TERM_MAX ((SF_WT_TERM_SP | SF_WT_TERM_PC) | SF_WT_TERM_BP)

/**
 * `bp'` = 走查时的**当前 bp**(这一帧没碰过 rbp,调用者的 bp 还在寄存器里)。两种终端取法
 * 都是「从链尾算出一个地址再读」,表达不了「原样保持」,所以要这一位;置位时 `off_bp8` 与
 * `term` 的 bp 位必须都为 0。
 */
#define SF_WT_REC_KEEP_BP (1 << 0)

#define SF_WT_REC_FLAG_ALL SF_WT_REC_KEEP_BP

/**
 * 三个终端偏移的单位:**8 字节**。它们指的是栈槽或指针字段,x86-64 上两者恒 8 对齐,
 * 所以低三位本来就是零、白占位宽。按 8 存把射程从 ±32 KB 拉到 ±262 KB,而 `-fstack-clash-protection`
 * 的探针循环恰好把 CFA 钉在「整个帧那么大」的偏移上(实测 32816~262200)。
 * **跳偏移不缩** —— 它指的是任意结构体字段,对齐没有这条保证。
 */
#define SF_WT_REC_OFF_SCALE 8

/**
 * 终端偏移按 8 缩放之后的字节射程。
 */
#define SF_WT_REC_OFF_MAX (32767 * SF_WT_REC_OFF_SCALE)

#define SF_WT_REC_OFF_MIN (-32768 * SF_WT_REC_OFF_SCALE)

/**
 * `comm` 字段的字节数 —— 与 uapi 的 `KVM_SF_COMM_LEN` 同值(内核那边的
 * `BUILD_BUG_ON(sizeof(struct sf_uwtab_comm) != 24)` 把两者钉在一起)。
 */
#define SF_UTAB_COMM_LEN 16

/**
 * blob 头字节数。
 */
#define SF_UTAB_HDR_BYTES 32

/**
 * 条目的 kind。
 */
enum SF_WT {
  /**
   * 序言窗口:`off < split` → CFA = rsp+8,否则 rsp+16;split 无符号。
   */
  SF_WT_PROLOGUE = 0,
  /**
   * 无帧区间,CFA = rsp + split*8;split 无符号 0..511。
   */
  SF_WT_FRAMELESS = 1,
  /**
   * GCC 栈重对齐的序言窗口:`off < split` → CFA = rsp+8(`lea 8(%rsp),%r10` 还没跑),
   * 否则 CFA = r10(只有叶子有 r10)。
   */
  SF_WT_REALIGN = 2,
  /**
   * CFA 处是完整 `pt_regs`;split = sp_offset/8,9 位有符号补码。
   */
  SF_WT_REGS = 3,
  /**
   * CFA 处是 iret 帧(ip@+0 cs@+8 sp@+24);split 同上,有符号。
   */
  SF_WT_REGS_PARTIAL = 4,
  /**
   * 语义同 `Frameless`,但 delta 不在条目里:载荷是 ESC 副表下标(9 位)。
   */
  SF_WT_FRAMELESS_ESC = 5,
  /**
   * 无名预留:生成器发不出、装载期拒装。
   */
  SF_WT_KIND_RSVD6 = 6,
  /**
   * 走查到此显式截断,split 装三档子码。
   */
  SF_WT_STOP = 7,
};
typedef uint32_t SF_WT;

/**
 * 配方取数模式。
 */
enum SF_WT_REC {
  /**
   * 上下文全在活寄存器里:`sp' = sp + delta + 8`、`pc' = [sp + delta]`、`bp' = bp`。
   */
  SF_WT_REC_CURRENT_STACK = 0,
  /**
   * 走 `base` 起的取数链。
   */
  SF_WT_REC_CHAIN = 1,
};
typedef uint8_t SF_WT_REC;

/**
 * 标停三档。`STOP` 条目的载荷花在「2 位子码 + 7 位配方 id」上。
 */
enum SF_WT_STOPSUB {
  /**
   * 链**完整**结束(pclntab `funcFlag_TOPFRAME`:goexit / mstart / rt0_go / sigtramp)。
   */
  SF_WT_STOPSUB_TOP = 0,
  /**
   * 换栈边界,带配方 id,走查器可按配方接续。
   */
  SF_WT_STOPSUB_SWITCH = 1,
  /**
   * 表达不了,**真损失** —— 完整性账本只把它记为损失。
   */
  SF_WT_STOPSUB_OPAQUE = 2,
};
typedef uint32_t SF_WT_STOPSUB;

/**
 * 一条 16 B 配方记录 —— 从一个寄存器起,跳 `n_hops` 次指针,再按三个偏移读出 `{sp, pc, bp}`。
 * 走查器撞上 `STOP_SWITCH` 就按条目里的配方 id 取这三个值,当**新叶子**接着走。
 *
 * 字段顺序选成 C 结构体天然零 padding(4×u8 + 5×i16 + u16 = 16 B),三方按同一份布局读写。
 *
 * **三个 `off_*8` 的单位是 8 字节**(名字里的 `8` 就是这个意思),不是字节 —— 三方读写都要
 * 乘回去。名字带单位是故意的:同样的位宽换个单位而字段名不变,是「装得进、补出假帧」那一类
 * 静默失效,编译器与 cbindgen 的闸都看不见。
 */
struct sf_wtab_recipe {
  SF_WT_REC mode;
  /**
   * 取数链起点寄存器。
   */
  uint8_t base;
  uint8_t n_hops;
  uint8_t term;
  /**
   * 跳偏移,**有符号、单位是字节**,超出 `n_hops` 的恒 0。
   */
  int16_t hop[SF_WT_MAX_HOPS];
  /**
   * 链尾 `sp'` 的偏移 / 8;**mode 0 借这个字段装 `delta`/8**(≥0)。
   */
  int16_t off_sp8;
  int16_t off_pc8;
  int16_t off_bp8;
  uint16_t flags;
};

/**
 * blob 头:magic + 三个计数 + 总长 + 两个保留字。
 */
struct sf_uwtab_hdr {
  /**
   * [`UTAB_MAGIC`],不带 NUL 结尾语义(8 字节全是内容)。
   */
  uint8_t magic[8];
  uint32_t n_comms;
  uint32_t n_routes;
  uint32_t n_tables;
  /**
   * blob 总字节数 == ioctl 的 `len`。
   */
  uint32_t total_len;
  /**
   * 恒 0。
   */
  uint32_t reserved[2];
};

/**
 * comm 目录的一条:一个进程名,以及它在路由数组里占的那一段。
 */
struct sf_uwtab_comm {
  /**
   * NUL 补齐,与 SFIDENT 段同一套语义(截到 15 + NUL)。
   */
  char comm[SF_UTAB_COMM_LEN];
  /**
   * 本 comm 第一条路由在 `routes[]` 里的下标。
   */
  uint32_t route_off;
  uint32_t route_cnt;
};

/**
 * 一条路由:guest VA 区间 → 表目录下标,外加把 rip 换算回文件原生地址的偏置。
 */
struct sf_uwtab_route {
  uint64_t va_start;
  uint64_t va_end;
  /**
   * `native_rip = rip + bias`。
   */
  int64_t bias;
  uint32_t table_idx;
  /**
   * 恒 0。
   */
  uint32_t pad;
};

/**
 * 表目录的一条:这个二进制的 SFWTAB7 镜像坐落在 blob 的哪一段。镜像自带 text 区间、各段
 * 尺寸与偏移,这里一个都不重述 —— 重述一份就是多一处能与它描述的表说法不一致的地方。
 */
struct sf_uwtab_table {
  /**
   * 从 blob 起点算的字节偏移,8 对齐。
   */
  uint32_t tab_off;
  uint32_t tab_len;
};

#endif  /* SF_WTAB_H */
