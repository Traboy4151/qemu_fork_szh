/*
 * sf/perf/utab — user-space frame table union upload. See utab.h. Clean-room.
 */
#include "qemu/osdep.h"
#include <linux/kvm.h>
#include "qemu/error-report.h"
#include "system/kvm.h"
#include "sf/perf/utab.h"
#include "sf/control/config.h"   /* perf.user_wtabs / perf.out / perf.utab_selftest */

/* SFWTAB5 (tools/sf/binscan/src/wtab/fmt.rs is the wire format's truth source for
 * magic and header size; the header's field order — hence TOTAL_OFF — is the
 * 「段布局」section of tools/sf/binscan/src/wtab/table.rs). This file carries each
 * per-binary image into the union blob WHOLE and unparsed — it only checks the
 * magic and that the header's total_len agrees with the file, because everything
 * else about the image is re-derived and re-checked by the kernel's
 * sf_wtab_validate(). */
#define SF_WT_HDR_BYTES 76
#define SF_WT_MAGIC     "SFWTAB5\0"
#define SF_WT_TOTAL_OFF 72   /* magic 8 + 64 header bytes; last field of the header */

/* SFUTAB3 wire structs. The consumer is sf-kvm.patch's struct sf_uwtab_{comm,route,table}
 * and these declarations are the same bytes — field order is chosen so plain C struct
 * layout already has zero compiler padding, checked below. Version discipline (old magic
 * hard-refused, never a compatibility branch) → plan 2026-08-19-03 §2.8. */
typedef struct {
    char     magic[8];       /* "SFUTAB3\0" */
    uint32_t n_comms;
    uint32_t n_routes;
    uint32_t n_tables;
    uint32_t total_len;      /* == blob length == ioctl len */
    uint32_t reserved[2];    /* 0 */
} SfUtabHdr;

typedef struct {
    char     comm[16];       /* NUL-padded, truncated to 15 + NUL — same as the SFIDENT section */
    uint32_t route_off;      /* index of this comm's first route in routes[] */
    uint32_t route_cnt;
} SfUtabComm;

typedef struct {
    uint64_t va_start;
    uint64_t va_end;
    int64_t  bias;           /* native_rip = rip + bias */
    uint32_t table_idx;
    uint32_t pad;
} SfUtabRoute;

/* Where this binary's SFWTAB5 image sits in the blob. Nothing about the image
 * is restated here — the image carries its own text range, sizes and segment
 * offsets, and a second copy would be a second thing that can be wrong. */
typedef struct {
    uint32_t tab_off;        /* bytes from blob start, 8-aligned */
    uint32_t tab_len;
} SfUtabTableDir;

QEMU_BUILD_BUG_ON(sizeof(SfUtabHdr) != 32);
QEMU_BUILD_BUG_ON(sizeof(SfUtabComm) != 24);
QEMU_BUILD_BUG_ON(sizeof(SfUtabRoute) != 32);
QEMU_BUILD_BUG_ON(sizeof(SfUtabTableDir) != 8);

/* ---- maps parsing: "# sf-maps 2" -> comm -> [ranges] (sf/dump.c produces it) ---- */

typedef struct {
    uint64_t start, end, file_off;
    char    *path;   /* owned; guest path, or a synthetic "[vdso]" */
} MapsLine;

typedef struct {
    char      *comm;    /* owned */
    GPtrArray *lines;   /* of MapsLine*, owned */
} CommBlock;

static void maps_line_free(gpointer p)
{
    MapsLine *m = p;

    g_free(m->path);
    g_free(m);
}

static void comm_block_free(gpointer p)
{
    CommBlock *c = p;

    g_free(c->comm);
    g_ptr_array_unref(c->lines);
    g_free(c);
}

/* -> GPtrArray<CommBlock*>, comms in first-seen order (multiple "P <comm>" blocks
 * for the same name accumulate into one — sf_maps_merge only dedups byte-identical
 * blocks, a genuine divergence still shares the comm here; KVM's non-overlap check
 * at upload time is what would catch a real conflict, this file does not guess). */
static GPtrArray *parse_maps(char *text, const char *path)
{
    GPtrArray *comms = g_ptr_array_new_with_free_func(comm_block_free);
    GHashTable *by_name = g_hash_table_new(g_str_hash, g_str_equal);  /* borrowed */
    g_auto(GStrv) lines = g_strsplit(text, "\n", 0);
    CommBlock *cur = NULL;

    if (!lines[0] || strcmp(lines[0], "# sf-maps 2")) {
        error_report("sf-utab: %s: first line is %s, want \"# sf-maps 2\" (the "
                     "host-merged maps artifact, sf/dump.c sf_maps_merge — the guest "
                     "wire format \"# sf-maps 1\" is not consumed here)",
                     path, lines[0] ? lines[0] : "(empty)");
        exit(1);
    }
    for (char **lp = lines + 1; *lp; lp++) {
        char *line = *lp;
        char *cols[6] = { NULL };
        char *save = NULL, *tok, *dash;
        int n = 0;
        MapsLine *m;

        if (!line[0]) {
            continue;
        }
        if (!strncmp(line, "P ", 2)) {
            const char *name = line + 2;

            cur = g_hash_table_lookup(by_name, name);
            if (!cur) {
                cur = g_new0(CommBlock, 1);
                cur->comm = g_strdup(name);
                cur->lines = g_ptr_array_new_with_free_func(maps_line_free);
                g_ptr_array_add(comms, cur);
                g_hash_table_insert(by_name, cur->comm, cur);
            }
            continue;
        }
        if (!cur) {
            error_report("sf-utab: %s: maps line before any \"P <comm>\" header: %s",
                         path, line);
            exit(1);
        }
        for (tok = strtok_r(line, " \t", &save); tok && n < 6;
             tok = strtok_r(NULL, " \t", &save)) {
            cols[n++] = tok;
        }
        if (n < 6) {
            error_report("sf-utab: %s: unparseable maps line (need >= 6 columns): %s",
                         path, line);
            exit(1);
        }
        dash = strchr(cols[0], '-');
        if (!dash) {
            error_report("sf-utab: %s: range column is not start-end: %s",
                         path, cols[0]);
            exit(1);
        }
        *dash = '\0';
        m = g_new0(MapsLine, 1);
        m->start = strtoull(cols[0], NULL, 16);
        m->end = strtoull(dash + 1, NULL, 16);
        m->file_off = strtoull(cols[2], NULL, 16);
        m->path = g_strdup(cols[5]);
        g_ptr_array_add(cur->lines, m);
    }
    g_hash_table_destroy(by_name);
    return comms;
}

/* ---- per-binary table assets: <perf.user_wtabs><guest-path>.sfwtab + .meta ---- */

typedef struct {
    uint32_t   idx;               /* position in the table directory */
    GByteArray *body;              /* the whole SFWTAB5 image, copied verbatim */
    int64_t    bias_elf;
} TableAsset;

static void table_asset_free(gpointer p)
{
    TableAsset *a = p;

    if (a) {
        g_byte_array_unref(a->body);
        g_free(a);
    }
}

/* NULL = no table for this path (logged once here, not an error — "[未落地]
 * per-binary 表资产化" explicitly leaves some binaries untabled and that is legal:
 * their ranges just stay frame-pointer-only). Missing/unparseable .meta for a
 * table that DOES exist is a hard error: a table without its bias computes wrong
 * addresses, which is worse than no table. */
static TableAsset *load_table_asset(const char *dir, const char *guest_path)
{
    g_autofree char *base = !strcmp(guest_path, "[vdso]")
        ? g_strdup_printf("%s/vdso", dir) : g_strdup_printf("%s%s", dir, guest_path);
    g_autofree char *sfwtab_path = g_strdup_printf("%s.sfwtab", base);
    g_autofree char *meta_path = g_strdup_printf("%s.meta", base);
    g_autofree char *meta_text = NULL;
    g_autofree char *blob = NULL;
    GError *err = NULL;
    gsize blob_len = 0;
    int64_t bias_elf;
    uint32_t total;
    TableAsset *a;

    if (!g_file_test(sfwtab_path, G_FILE_TEST_EXISTS)) {
        fprintf(stderr, "sf-utab: no table for %s, FP only\n", guest_path);
        return NULL;
    }
    if (!g_file_get_contents(meta_path, &meta_text, NULL, &err)) {
        error_report("sf-utab: %s exists but %s: %s (the pair is generated together "
                     "by tools/sf/binscan sf-wtab; regenerate both)",
                     sfwtab_path, meta_path, err->message);
        exit(1);
    }
    if (sscanf(meta_text, "bias_elf=%" SCNi64, &bias_elf) != 1) {
        error_report("sf-utab: %s does not parse as \"bias_elf=0x...\"", meta_path);
        exit(1);
    }
    if (!g_file_get_contents(sfwtab_path, &blob, &blob_len, &err)) {
        error_report("sf-utab: read %s: %s", sfwtab_path, err->message);
        exit(1);
    }
    if (blob_len < SF_WT_HDR_BYTES || memcmp(blob, SF_WT_MAGIC, 8)) {
        error_report("sf-utab: %s is not a SFWTAB5 image (bad magic or short read, "
                     "%zu bytes) — regenerate it with the current generator",
                     sfwtab_path, (size_t)blob_len);
        exit(1);
    }
    memcpy(&total, blob + SF_WT_TOTAL_OFF, 4);
    if (total != blob_len) {
        error_report("sf-utab: %s: header says the image is %u bytes but the file is "
                     "%zu — regenerate it", sfwtab_path, total, (size_t)blob_len);
        exit(1);
    }
    a = g_new0(TableAsset, 1);
    a->bias_elf = bias_elf;
    a->body = g_byte_array_sized_new(blob_len);
    g_byte_array_append(a->body, (const guint8 *)blob, blob_len);
    return a;
}

/* Cache keyed on the maps path string: a "[vdso]" or a shared .so is looked up
 * once no matter how many comms/ranges reference it. g_hash_table_contains (not
 * just lookup) is what tells "never tried" from "tried, no table" — both read as
 * a NULL value otherwise. table_list is index-ordered (idx == position), which is
 * what lets a route's table_idx double as the table directory index. */
static TableAsset *table_for_path(const char *dir, const char *guest_path,
                                  GHashTable *cache, GPtrArray *table_list)
{
    TableAsset *a;

    if (g_hash_table_contains(cache, guest_path)) {
        return g_hash_table_lookup(cache, guest_path);
    }
    a = load_table_asset(dir, guest_path);
    if (a) {
        a->idx = table_list->len;
        g_ptr_array_add(table_list, a);
    }
    g_hash_table_insert(cache, g_strdup(guest_path), a);
    return a;
}

static gint route_cmp(gconstpointer pa, gconstpointer pb)
{
    const SfUtabRoute *a = pa, *b = pb;

    return (a->va_start > b->va_start) - (a->va_start < b->va_start);
}

/* Assemble the SFUTAB3 blob from the parsed comms + resolved table cache. Returns
 * a GByteArray the caller owns, or NULL if not one route resolved to a table
 * (nothing to upload — same "legal off" outcome as an empty perf.user_wtabs). */
static GByteArray *build_utab(const char *dir, GPtrArray *comms)
{
    GHashTable *table_cache = g_hash_table_new_full(g_str_hash, g_str_equal,
                                                     g_free, table_asset_free);
    GPtrArray *table_list = g_ptr_array_new();   /* borrowed from table_cache */
    GArray *comm_dir = g_array_new(FALSE, TRUE, sizeof(SfUtabComm));
    GArray *routes = g_array_new(FALSE, TRUE, sizeof(SfUtabRoute));
    GArray *table_dir = g_array_new(FALSE, TRUE, sizeof(SfUtabTableDir));
    GByteArray *body = g_byte_array_new();
    GByteArray *blob;
    SfUtabHdr hdr = { 0 };
    uint32_t body_base;

    for (guint ci = 0; ci < comms->len; ci++) {
        CommBlock *cb = g_ptr_array_index(comms, ci);
        GArray *my_routes = g_array_new(FALSE, TRUE, sizeof(SfUtabRoute));
        SfUtabComm ce = { 0 };

        for (guint li = 0; li < cb->lines->len; li++) {
            MapsLine *m = g_ptr_array_index(cb->lines, li);
            TableAsset *ta = table_for_path(dir, m->path, table_cache, table_list);
            SfUtabRoute r;

            if (!ta) {
                continue;
            }
            r.va_start = m->start;
            r.va_end = m->end;
            r.bias = ta->bias_elf + (int64_t)m->file_off - (int64_t)m->start;
            r.table_idx = ta->idx;
            r.pad = 0;
            g_array_append_val(my_routes, r);
        }
        if (my_routes->len == 0) {
            g_array_free(my_routes, TRUE);
            continue;
        }
        g_array_sort(my_routes, route_cmp);
        strncpy(ce.comm, cb->comm, 15);
        ce.route_off = routes->len;
        ce.route_cnt = my_routes->len;
        g_array_append_val(comm_dir, ce);
        g_array_append_vals(routes, my_routes->data, my_routes->len);
        g_array_free(my_routes, TRUE);
    }

    if (routes->len == 0) {
        fprintf(stderr, "sf-utab: no maps range matched a table under %s, user "
                        "frames FP only\n", dir);
        g_hash_table_destroy(table_cache);
        g_ptr_array_free(table_list, TRUE);
        g_array_free(comm_dir, TRUE);
        g_array_free(routes, TRUE);
        g_array_free(table_dir, TRUE);
        g_byte_array_unref(body);
        return NULL;
    }

    body_base = (uint32_t)(sizeof(SfUtabHdr) + comm_dir->len * sizeof(SfUtabComm) +
                           routes->len * sizeof(SfUtabRoute) +
                           table_list->len * sizeof(SfUtabTableDir));
    for (guint ti = 0; ti < table_list->len; ti++) {
        TableAsset *ta = g_ptr_array_index(table_list, ti);
        SfUtabTableDir td;

        /* 8-align each image: its recipe records are 8-aligned inside it, and
         * the kernel refuses an unaligned tab_off rather than fix it up. */
        while ((body_base + body->len) & 7) {
            g_byte_array_append(body, (const guint8 *)"\0", 1);
        }
        td.tab_off = body_base + body->len;
        td.tab_len = ta->body->len;
        g_array_append_val(table_dir, td);
        g_byte_array_append(body, ta->body->data, ta->body->len);
    }

    memcpy(hdr.magic, "SFUTAB3\0", 8);
    hdr.n_comms = comm_dir->len;
    hdr.n_routes = routes->len;
    hdr.n_tables = table_list->len;
    hdr.total_len = body_base + body->len;

    blob = g_byte_array_sized_new(hdr.total_len);
    g_byte_array_append(blob, (const guint8 *)&hdr, sizeof(hdr));
    g_byte_array_append(blob, (const guint8 *)comm_dir->data,
                        comm_dir->len * sizeof(SfUtabComm));
    g_byte_array_append(blob, (const guint8 *)routes->data,
                        routes->len * sizeof(SfUtabRoute));
    g_byte_array_append(blob, (const guint8 *)table_dir->data,
                        table_dir->len * sizeof(SfUtabTableDir));
    g_byte_array_append(blob, body->data, body->len);

    fprintf(stderr, "sf-utab: %u comms %u routes %u tables %u bytes\n",
            hdr.n_comms, hdr.n_routes, hdr.n_tables, hdr.total_len);

    g_hash_table_destroy(table_cache);
    g_ptr_array_free(table_list, TRUE);
    g_array_free(comm_dir, TRUE);
    g_array_free(routes, TRUE);
    g_array_free(table_dir, TRUE);
    g_byte_array_unref(body);
    return blob;
}

static void utab_selftest_dump(GByteArray *blob)
{
    printf("sf-utab: perf.utab_selftest — %u byte blob, hexdump:\n", blob->len);
    for (guint i = 0; i < blob->len; i += 16) {
        printf("%08x:", i);
        for (guint j = i; j < i + 16 && j < blob->len; j++) {
            printf(" %02x", blob->data[j]);
        }
        printf("\n");
    }
    fflush(stdout);
}

void sf_uwtab_init(void)
{
    const char *dir = sf_config()->user_wtabs;
    const char *out = sf_config()->perf_out;
    g_autofree char *maps_path = NULL;
    g_autofree char *maps_text = NULL;
    GPtrArray *comms;
    GByteArray *blob;
    struct kvm_sf_user_frame_table uft = { 0 };
    GError *err = NULL;
    int r;

    /* perf.utab_selftest promises "build the blob, hexdump it, exit(0)". Each
     * `return` below is a run that would instead go on WITHOUT the blob, i.e.
     * report success from a selftest that never ran, so under the selftest they
     * are fatal and name the missing precondition. (perf.out is the fourth one;
     * it is checked in sf_stacks_init, which returns before calling us.) */
    bool selftest = sf_config()->utab_selftest;

    if (!dir[0]) {
        if (selftest) {
            error_report("sf-utab: perf.utab_selftest needs perf.user_wtabs — "
                         "there is no table directory to build a blob from");
            exit(1);
        }
        return;   /* legal: no per-binary tables this run, same as perf.kernel_wtab unset */
    }
    maps_path = g_strdup_printf("%s.maps", out);
    if (!g_file_test(maps_path, G_FILE_TEST_EXISTS)) {
        if (selftest) {
            error_report("sf-utab: perf.utab_selftest needs the maps artifact, "
                         "and %s does not exist", maps_path);
            exit(1);
        }
        if (!sf_config()->dangerously_skip_wtab) {
            /* 人类拍板 2026-08-18:装了表却没有 maps = 用户帧照样退回纯 FP,和压根没装表
             * 一样坏,而且更隐蔽(配置上看着装了)。所以这里也 fail-stop,同一个开关放行。 */
            error_report("sf-utab: perf.user_wtabs 给了,但 %s 不存在 —— 用户表要按 maps "
                         "路由到每个二进制,没有它用户帧就退回纯 FP(断点打在函数入口的栈会"
                         "静默少一帧)。打开 dump.maps=1 并给 dump.maps_fp,或显式给 "
                         "perf.dangerously_skip_wtab=1", maps_path);
            exit(1);
        }
        fprintf(stderr, "sf-utab: no maps at %s, user frames FP only this run\n",
                maps_path);
        return;
    }
    if (!g_file_get_contents(maps_path, &maps_text, NULL, &err)) {
        error_report("sf-utab: read %s: %s", maps_path, err->message);
        exit(1);
    }

    comms = parse_maps(maps_text, maps_path);
    blob = build_utab(dir, comms);
    g_ptr_array_free(comms, TRUE);
    if (!blob) {
        if (selftest) {
            error_report("sf-utab: perf.utab_selftest built no blob — not one "
                         "mapped binary in %s.maps resolved to a table under %s",
                         out, dir);
            exit(1);
        }
        return;
    }

    if (selftest) {
        utab_selftest_dump(blob);
        exit(0);
    }

    uft.blob = (uint64_t)(uintptr_t)blob->data;
    uft.len = blob->len;
    r = kvm_vm_ioctl(kvm_state, KVM_SF_USER_FRAME_TABLE, &uft);
    if (r < 0) {
        if (r == -ENOTTY) {
            error_report("sf-utab: KVM_SF_USER_FRAME_TABLE not supported by this kvm "
                         "module — rebuild and hot-swap it (vendor/linux/"
                         "sf-kvm-npt-dbit/build-and-load.sh)");
        } else {
            error_report("sf-utab: KVM_SF_USER_FRAME_TABLE(%u bytes) failed: %s",
                         blob->len, strerror(-r));
        }
        exit(1);
    }
    g_byte_array_unref(blob);
}
