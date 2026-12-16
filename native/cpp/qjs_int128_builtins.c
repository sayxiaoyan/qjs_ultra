/*
 * qjs_int128_builtins.c
 *
 * 背景
 * ----
 * clang 在 32 位 ARM (armeabi-v7a) 上仍支持 __int128 算术，Temporal 用
 * js_int128_t 存放纳秒值。但 int128 <-> double 的转换（非算术）需要编译器
 * 运行时支持：__fixdfti（double -> int128）与 __floattidf（int128 -> double）。
 *
 * Android NDK 的 32 位运行时库
 *   libclang_rt.builtins-arm-android.a
 * 只提供 64 位版本（__fixdfdi / __floatdidf），不含 128 位版本，于是：
 *   ld.lld: error: undefined symbol: __fixdfti
 *   ld.lld: error: undefined symbol: __floattidf
 *
 * 为什么不在调用点改代码
 * --------------------
 * 链接器报告的是 "referenced 12 more times" / "15 more times"，即十数处
 * 分散在 duration.c / zoneddatetime.c / instant.c 等文件中。逐处改写既
 * 容易漏，也会改变 Temporal 的精度语义。补齐这两个符号一次覆盖全部调用点。
 *
 * 语义
 * ----
 * 与 C 标准及 compiler-rt 一致：
 *   - int128 -> double：就近舍入、半值取偶（round-to-nearest-even）
 *   - double -> int128：向零截断；超出可表示范围属未定义行为，此处保守返回 0
 *
 * 只在 32 位编译导出符号；64 位运行时自带，避免重复定义。
 */

#include <math.h>
#include <stdint.h>

#if defined(__SIZEOF_INT128__)

typedef __int128 qjs_i128_t;
typedef unsigned __int128 qjs_u128_t;

/* int128 -> double：就近偶数舍入 */
static inline double qjs_i128_to_double(qjs_i128_t v)
{
    if (v == 0) return 0.0;

    const int neg = (v < 0);
    /* 取绝对值时避免 -INT128_MIN 溢出 */
    qjs_u128_t u = neg ? (qjs_u128_t)(-(v + 1)) + (qjs_u128_t)1 : (qjs_u128_t)v;

    uint64_t hi = (uint64_t)(u >> 64);
    uint64_t lo = (uint64_t)u;

    /* 有效位长度：hi ? 128-clz(hi) : 64-clz(lo) */
    int bits = hi ? (128 - __builtin_clzll(hi))
                  : (lo ? (64 - __builtin_clzll(lo)) : 0);
    if (bits <= 53) {
        double r = (double)lo;          /* 53 位以内，精确 */
        return neg ? -r : r;
    }

    const int s = bits - 53;            /* 需要丢弃的低位数 */
    qjs_u128_t kept = u >> s;
    qjs_u128_t rem = u - (kept << s);
    qjs_u128_t half = (qjs_u128_t)1 << (s - 1);
    if (rem > half || (rem == half && (kept & 1)))
        kept += 1;                      /* 进位；kept 最多 2^53，仍可精确表示 */

    double r = ldexp((double)(uint64_t)kept, s);   /* 2 的幂缩放无舍入误差 */
    return neg ? -r : r;
}

/* double -> int128：向零截断 */
static inline qjs_i128_t qjs_double_to_i128(double d)
{
    if (d != d) return 0;               /* NaN */
    if (d == 0.0) return 0;

    const int neg = (d < 0.0);
    double a = neg ? -d : d;
    /* 此处一次拦掉全部非法输入：|d| < 1 截断为 0；±inf 与 >= 2^127 属越界，
       保守返回 0。同时保证后面对 a 的整数转换绝不发生在 inf 上（那是 UB）。 */
    if (!(a >= 1.0) || !(a < 0x1p127)) return 0;

    int e = 0;
    double m = frexp(a, &e);            /* a = m * 2^e, 0.5 <= m < 1 */

    uint64_t mant = (uint64_t)ldexp(m, 53);   /* 53 位有效位，精确 */
    const int sh = e - 53;

    qjs_u128_t r;
    if (sh >= 0) {
        if (sh > 74) return 0;          /* > INT128_MAX 附近，保守返回 0 */
        r = (qjs_u128_t)mant << sh;
    } else {
        r = (qjs_u128_t)mant >> (-sh);  /* a >= 1 时 -sh <= 52 */
    }

    return neg ? -(qjs_i128_t)r : (qjs_i128_t)r;
}

#if !defined(__LP64__)
/* 仅 32 位：补齐 compiler-rt 缺失的两个 128 位转换例程。
   hidden 可见性：满足本库内部链接，同时不污染对外 ABI。 */
__attribute__((visibility("hidden")))
double __floattidf(qjs_i128_t v)
{
    return qjs_i128_to_double(v);
}

__attribute__((visibility("hidden")))
qjs_i128_t __fixdfti(double d)
{
    return qjs_double_to_i128(d);
}
#endif /* !__LP64__ */

#endif /* __SIZEOF_INT128__ */
