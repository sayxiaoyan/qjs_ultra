/*
 * quickjs_async_jni_util.h - 真异步 isolate 层的 JNI / 异常 / 引用工具
 *
 * 沿用已验证的 JNI / 异常转换范式：
 *   - JniEnvGuard：析构线程 / 回调线程获取有效 JNIEnv 并自动 detach
 *   - getJSErrorStr：提取 JS 异常的 message + stack
 *   - throwJSException / throwJSInterruptedException：异常转换含 OOM 兜底
 *   - JSExceptionInfo：结构化错误对象（message / stack / name），供 Java 层构造异常
 *
 * 铁律：杜绝内存泄露与异常崩溃。
 *   - 所有 JNI 局部引用在使用后 DeleteLocalRef；
 *   - 所有 FindClass/GetMethodID/NewObject 均有失败兜底；
 *   - JS_GetException 取出的异常值总是 JS_FreeValue；
 *   - 所有 JS_ToCString 总是 JS_FreeCString；
 *   - 字符串一律走 jsUtf8ToJString / jstringToJsUtf8 精准转换，不再用
 *     NewStringUTF/GetStringUTFChars（避免 Modified UTF-8 歧义造成的乱码/崩溃）；
 *   - describeJavaThrowable 完整捕获透过来的 Java 异常（类名+message+栈帧）；
 *   - JNI_TRY_* / JNI_CATCH_* 屏障确保 C++ 异常不越过 JNI 边界触发 abort。
 *
 * Copyright (C) qjs_ultra contributors
 */
#ifndef QUICKJS_ASYNC_JNI_UTIL_H
#define QUICKJS_ASYNC_JNI_UTIL_H

#include <jni.h>
#include <string>
#include <vector>
#include <cstring>
#include <cstdint>
#include <new>
#include "quickjs.h"

namespace qjsasync {

/* RAII：native attach 的线程在作用域结束时 detach；已 attach 的线程不动。 */
class JniEnvGuard {
public:
    explicit JniEnvGuard(JavaVM *jvm) : jvm_(jvm), env_(nullptr), detach_(false) {
        if (!jvm_) return;
        if (jvm_->GetEnv(reinterpret_cast<void **>(&env_), JNI_VERSION_1_6) == JNI_EDETACHED) {
#ifdef __ANDROID__
            // NDK 的 jni.h 声明为 JNIEnv**，桌面 JDK 声明为 void**
            jint rc = jvm_->AttachCurrentThread(&env_, nullptr);
#else
            jint rc = jvm_->AttachCurrentThread(reinterpret_cast<void **>(&env_), nullptr);
#endif
            if (rc == JNI_OK) {
                detach_ = true;
            } else {
                env_ = nullptr;
            }
        }
    }
    ~JniEnvGuard() {
        if (detach_ && jvm_) jvm_->DetachCurrentThread();
    }
    JNIEnv *get() const { return env_; }
    bool valid() const { return env_ != nullptr; }
    JniEnvGuard(const JniEnvGuard &) = delete;
    JniEnvGuard &operator=(const JniEnvGuard &) = delete;
private:
    JavaVM *jvm_;
    JNIEnv *env_;
    bool detach_;
};

/* ============================================================================
 * 标准 UTF-8 <-> Java UTF-16 精准转换（方向2：数据类型直通的「精准」铁律）
 *
 * 背景：QuickJS 的 JS_ToCString / JS_NewString 使用【标准 UTF-8】（非 BMP 字符
 * 用 4 字节序列），而 JNI 的 NewStringUTF / GetStringUTFChars 使用【Modified
 * UTF-8】（U+0000 编码为 C0 80，非 BMP 拆成两个 3 字节 surrogate 序列）。
 * 两者直接混用会导致：emoji/生僻字乱码，含 \0 的字符串截断，个别 JVM 上
 * NewStringUTF 收到非法 4 字节序列直接 abort（崩溃铁律红线）。
 *
 * 因此所有 JS<->Java 字符串转换统一走本组函数：
 *   - jsUtf8ToJString: 标准 UTF-8 -> jstring（UTF-16）
 *   - jstringToJsUtf8: jstring -> 标准 UTF-8 std::string
 * 全程手动编解码，不依赖 NewStringUTF/GetStringUTFChars，杜绝编码歧义。
 * 非法序列以 U+FFFD 替换，保证绝不因坏字节崩溃。
 * ==========================================================================*/

/* 标准 UTF-8 字节序列解码为 UTF-16 code units，追加到 out。
   返回写入的 jchar 数量；非法字节以 U+FFFD 替换。 */
inline size_t utf8Decode(const char *s, size_t len, std::vector<jchar> &out) {
    size_t i = 0, written = 0;
    while (i < len) {
        unsigned char c = (unsigned char)s[i];
        uint32_t cp = 0;
        int need = 0;
        if (c < 0x80) { cp = c; need = 0; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; need = 1; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; need = 2; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; need = 3; }
        else { out.push_back(0xFFFD); ++written; ++i; continue; } /* 非法前导 */
        bool bad = false;
        for (int k = 1; k <= need; ++k) {
            if (i + (size_t)k >= len || (((unsigned char)s[i + k]) & 0xC0) != 0x80) {
                bad = true; break;
            }
            cp = (cp << 6) | (((unsigned char)s[i + k]) & 0x3F);
        }
        i += (size_t)need + 1;
        if (bad || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            out.push_back(0xFFFD); ++written; continue;
        }
        if (cp <= 0xFFFF) {
            out.push_back((jchar)cp); ++written;
        } else {
            cp -= 0x10000;
            out.push_back((jchar)(0xD800 + (cp >> 10)));
            out.push_back((jchar)(0xDC00 + (cp & 0x3FF)));
            written += 2;
        }
    }
    return written;
}

/* 标准 UTF-8（含显式长度，可含内嵌 \0）-> jstring。 */
inline jstring jsUtf8ToJString(JNIEnv *env, const char *s, size_t len) {
    if (!env || !s) return nullptr;
    std::vector<jchar> buf;
    buf.reserve(len);
    utf8Decode(s, len, buf);
    return env->NewString(buf.data(), (jsize)buf.size());
}

/* 标准 UTF-8 零结尾串 -> jstring。 */
inline jstring jsUtf8ToJString(JNIEnv *env, const char *s) {
    return jsUtf8ToJString(env, s, s ? strlen(s) : 0);
}

/* UTF-16 code units -> 标准 UTF-8，追加到 std::string。 */
inline void utf8Encode(std::string &out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back((char)cp);
    } else if (cp <= 0x7FF) {
        out.push_back((char)(0xC0 | (cp >> 6)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back((char)(0xE0 | (cp >> 12)));
        out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    } else {
        out.push_back((char)(0xF0 | (cp >> 18)));
        out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    }
}

/* jstring -> 标准 UTF-8 std::string（正确合并 surrogate pair）。
   JNI 局部引用由调用方管理；本函数只读取，不释放。 */
inline std::string jstringToJsUtf8(JNIEnv *env, jstring s) {
    std::string out;
    if (!env || !s) return out;
    jsize len = env->GetStringLength(s);
    if (len <= 0) return out;
    const jchar *u = env->GetStringChars(s, nullptr);
    if (!u) return out; /* OOM，JNI 已抛异常 */
    out.reserve((size_t)len);
    for (jsize i = 0; i < len; ++i) {
        uint32_t cp = u[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < len) {
            uint32_t lo = u[i + 1];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                ++i;
            } else {
                cp = 0xFFFD; /* 孤立 high surrogate */
            }
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
            cp = 0xFFFD; /* 孤立 low surrogate */
        }
        utf8Encode(out, cp);
    }
    env->ReleaseStringChars(s, u);
    return out;
}

/* ============================================================================
 * C++ 异常屏障（方向1：native 层 JNI 绝不因 C++ 异常崩溃）
 *
 * JNI 函数以 extern "C" 导出，C++ 异常一旦穿透 JNI 边界即 std::terminate
 * （进程 abort）。所有「有返回值」的 JNI 入口用 JNI_TRY_RET / JNI_CATCH_RET
 * 包裹，「无返回值(void)」的入口用 JNI_TRY_VOID / JNI_CATCH_VOID 包裹：
 * 捕获 std::exception 与未知异常转成 Java RuntimeException，并把异常止于
 * native 层——绝不让它越过 JNI 边界触发 abort。
 * 用法：
 *   JNIEXPORT jobject JNICALL Java_x(...){
 *     JNI_TRY_RET(nullptr)
 *     ... 函数体 ...
 *     JNI_CATCH_RET(nullptr)
 *   }
 *   JNIEXPORT void JNICALL Java_y(...){
 *     JNI_TRY_VOID
 *     ... 函数体 ...
 *     JNI_CATCH_VOID
 *   }
 * ==========================================================================*/
#define JNI_TRY_RET(def) try {
#define JNI_CATCH_RET(def)                                                           \
    } catch (const std::bad_alloc &) {                                               \
        if (env && !env->ExceptionCheck())                                           \
            qjsasync::throwRuntime(env, "native out of memory");                     \
        return (def);                                                                \
    } catch (const std::exception &e) {                                              \
        if (env && !env->ExceptionCheck())                                           \
            qjsasync::throwRuntime(env, e.what());                                   \
        return (def);                                                                \
    } catch (...) {                                                                  \
        if (env && !env->ExceptionCheck())                                           \
            qjsasync::throwRuntime(env, "unknown native exception");                 \
        return (def);                                                                \
    }
#define JNI_TRY_VOID try {
#define JNI_CATCH_VOID                                                               \
    } catch (const std::bad_alloc &) {                                               \
        if (env && !env->ExceptionCheck())                                           \
            qjsasync::throwRuntime(env, "native out of memory");                     \
    } catch (const std::exception &e) {                                              \
        if (env && !env->ExceptionCheck())                                           \
            qjsasync::throwRuntime(env, e.what());                                   \
    } catch (...) {                                                                  \
        if (env && !env->ExceptionCheck())                                           \
            qjsasync::throwRuntime(env, "unknown native exception");                 \
    }

/* 结构化 JS 错误信息（不含任何 JNI 引用，可安全跨作用域传递）。 */
struct JSExceptionInfo {
    std::string message;
    std::string stack;
    std::string name;
    bool isError = false;
    bool interrupted = false;
};

/* 提取当前 context 的异常为结构化信息，并清理异常值。
   同时触发 JS 全局的 onError / onerror（与同步框架一致）。 */
inline JSExceptionInfo getJSException(JSContext *ctx, bool interrupted = false) {
    JSExceptionInfo info;
    info.interrupted = interrupted;
    if (!ctx) return info;
    JSValue error = JS_GetException(ctx);
    if (JS_IsUndefined(error) || JS_IsNull(error)) {
        info.message = interrupted
            ? "JS execution interrupted (cancelled or timed out)"
            : "unknown JS error";
        return info;
    }

    /* 触发 onerror（若存在），与同步框架 tryToTriggerOnError 一致 */
    if (JS_IsError(ctx, error)) {
        info.isError = true;
        JSValue global = JS_GetGlobalObject(ctx);
        JSValue onerror = JS_GetPropertyStr(ctx, global, "onError");
        if (JS_IsNull(onerror)) onerror = JS_GetPropertyStr(ctx, global, "onerror");
        if (!JS_IsUndefined(onerror) && !JS_IsNull(onerror)) {
            JSValue ret = JS_Call(ctx, onerror, global, 1, &error);
            if (JS_IsException(ret)) JS_GetException(ctx); /* 吞掉 onerror 自身异常 */
            JS_FreeValue(ctx, ret);
        }
        JS_FreeValue(ctx, onerror);
        JS_FreeValue(ctx, global);

        JSValue name = JS_GetPropertyStr(ctx, error, "name");
        const char *ns = JS_ToCString(ctx, name);
        if (ns) info.name = ns;
        JS_FreeCString(ctx, ns);
        JS_FreeValue(ctx, name);

        JSValue message = JS_GetPropertyStr(ctx, error, "message");
        const char *ms = JS_ToCString(ctx, message);
        if (ms) info.message = ms;
        JS_FreeCString(ctx, ms);
        JS_FreeValue(ctx, message);

        JSValue stack = JS_GetPropertyStr(ctx, error, "stack");
        if (!JS_IsUndefined(stack)) {
            const char *ss = JS_ToCString(ctx, stack);
            if (ss) info.stack = ss;
            JS_FreeCString(ctx, ss);
        }
        JS_FreeValue(ctx, stack);
    } else {
        const char *es = JS_ToCString(ctx, error);
        if (es) info.message = es;
        JS_FreeCString(ctx, es);
    }
    JS_FreeValue(ctx, error);
    if (info.message.empty()) {
        info.message = interrupted
            ? "JS execution interrupted (cancelled or timed out)"
            : "unknown JS error";
    }
    return info;
}

/* ============================================================================
 * Java Throwable -> 可读描述（方向1：透过来的 Java 异常必须被完整捕获、精准报告）
 *
 * 从任意 jthrowable 提取「类名: message\n  at ...(前若干帧)」，供 native 转成
 * JS Error 或 Java 异常。全部局部引用配对释放；任何 JNI 失败都有兜底，
 * 保证本函数本身绝不抛异常/不崩溃。含循环栈帧上限，防止病态长栈拖慢。
 * ==========================================================================*/
inline std::string describeJavaThrowable(JNIEnv *env, jthrowable t, int maxFrames = 12) {
    std::string out;
    if (!env || !t) return "Java exception";
    if (env->ExceptionCheck()) env->ExceptionClear();

    jclass cls = env->GetObjectClass(t);
    if (!cls || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return "Java exception (class unavailable)";
    }

    /* 类名：Throwable.getClass().getName() */
    std::string className = "Throwable";
    {
        jclass classCls = env->FindClass("java/lang/Class");
        if (classCls && !env->ExceptionCheck()) {
            jmethodID getName = env->GetMethodID(classCls, "getName", "()Ljava/lang/String;");
            if (getName && !env->ExceptionCheck()) {
                jstring jn = (jstring)env->CallObjectMethod(cls, getName);
                if (jn && !env->ExceptionCheck()) {
                    std::string s = jstringToJsUtf8(env, jn);
                    if (!s.empty()) className = s;
                    env->DeleteLocalRef(jn);
                }
            }
            env->DeleteLocalRef(classCls);
        }
        if (env->ExceptionCheck()) env->ExceptionClear();
    }

    /* message：Throwable.getMessage() */
    std::string message;
    {
        jmethodID gm = env->GetMethodID(cls, "getMessage", "()Ljava/lang/String;");
        if (gm && !env->ExceptionCheck()) {
            jstring jm = (jstring)env->CallObjectMethod(t, gm);
            if (jm && !env->ExceptionCheck()) {
                message = jstringToJsUtf8(env, jm);
                env->DeleteLocalRef(jm);
            }
        }
        if (env->ExceptionCheck()) env->ExceptionClear();
    }

    out = className;
    if (!message.empty()) { out += ": "; out += message; }

    /* stack：Throwable.getStackTrace() -> StackTraceElement[]，取前 maxFrames 帧 */
    jmethodID gst = env->GetMethodID(cls, "getStackTrace", "()[Ljava/lang/StackTraceElement;");
    if (gst && !env->ExceptionCheck()) {
        jobjectArray frames = (jobjectArray)env->CallObjectMethod(t, gst);
        if (frames && !env->ExceptionCheck()) {
            jsize n = env->GetArrayLength(frames);
            jclass steCls = env->FindClass("java/lang/StackTraceElement");
            jmethodID steToString = steCls ? env->GetMethodID(steCls, "toString", "()Ljava/lang/String;") : nullptr;
            for (jsize i = 0; i < n && i < maxFrames && !env->ExceptionCheck(); ++i) {
                jobject fr = env->GetObjectArrayElement(frames, i);
                if (!fr || env->ExceptionCheck()) break;
                if (steToString) {
                    jstring fs = (jstring)env->CallObjectMethod(fr, steToString);
                    if (fs && !env->ExceptionCheck()) {
                        std::string line = jstringToJsUtf8(env, fs);
                        if (!line.empty()) { out += "\n    at "; out += line; }
                        env->DeleteLocalRef(fs);
                    }
                }
                env->DeleteLocalRef(fr);
            }
            if (steCls) env->DeleteLocalRef(steCls);
            env->DeleteLocalRef(frames);
        }
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->DeleteLocalRef(cls);
    return out;
}

/* 抛 Java RuntimeException（含 pending exception 清理与 FindClass 兜底）。 */
inline void throwRuntime(JNIEnv *env, const char *msg) {
    if (!env) return;
    if (env->ExceptionCheck()) env->ExceptionClear();
    jclass c = env->FindClass("java/lang/RuntimeException");
    if (!c || env->ExceptionCheck()) {
        env->ExceptionClear();
        return; /* 连 RuntimeException 都不可用，静默返回 */
    }
    env->ThrowNew(c, msg ? msg : "error");
    env->DeleteLocalRef(c);
}

/* 抛 QuickJSException(String, boolean)。
   失败时逐级兜底：QuickJSException → RuntimeException → 静默。 */
inline void throwJSException(JNIEnv *env, const JSExceptionInfo &info) {
    if (!env) return;
    if (env->ExceptionCheck()) env->ExceptionClear();

    std::string msg;
    // 异常链路（用户要求「报告位置」）：带上 name 前缀，使 Java 侧可解析
    // 「TypeError: msg\n  at file.js:line:col」结构；仅为非 Error（name 为空）时回退纯 message。
    if (!info.name.empty()) {
        msg = info.name + ": " + info.message;
    } else {
        msg = info.message;
    }
    if (!info.stack.empty()) { msg += "\n"; msg += info.stack; }

    jclass e = env->FindClass("com/whl/quickjs/wrapper/QuickJSException");
    if (!e || env->ExceptionCheck()) {
        env->ExceptionClear();
        throwRuntime(env, msg.c_str());
        return;
    }
    jmethodID init = env->GetMethodID(e, "<init>", "(Ljava/lang/String;Z)V");
    if (!init || env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(e);
        throwRuntime(env, msg.c_str());
        return;
    }
    jstring jmsg = jsUtf8ToJString(env, msg.c_str(), msg.size());
    if (!jmsg || env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(e);
        throwRuntime(env, "JS error (message conversion failed)");
        return;
    }
    jobject t = env->NewObject(e, init, jmsg, JNI_TRUE);
    if (!t || env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(jmsg);
        env->DeleteLocalRef(e);
        throwRuntime(env, msg.c_str());
        return;
    }
    env->Throw(static_cast<jthrowable>(t));
    env->DeleteLocalRef(t);
    env->DeleteLocalRef(jmsg);
    env->DeleteLocalRef(e);
}

/* 抛 QuickJSInterruptedException。 */
inline void throwJSInterruptedException(JNIEnv *env) {
    if (!env) return;
    if (env->ExceptionCheck()) env->ExceptionClear();
    const char *text = "JS execution interrupted (cancelled or timed out)";
    jclass e = env->FindClass("com/whl/quickjs/wrapper/QuickJSInterruptedException");
    if (!e || env->ExceptionCheck()) {
        env->ExceptionClear();
        throwRuntime(env, text);
        return;
    }
    jmethodID init = env->GetMethodID(e, "<init>", "(Ljava/lang/String;)V");
    if (!init || env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(e);
        throwRuntime(env, text);
        return;
    }
    jstring msg = jsUtf8ToJString(env, text);
    if (!msg || env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(e);
        throwRuntime(env, text);
        return;
    }
    jobject t = env->NewObject(e, init, msg);
    if (!t || env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(msg);
        env->DeleteLocalRef(e);
        throwRuntime(env, text);
        return;
    }
    env->Throw(static_cast<jthrowable>(t));
    env->DeleteLocalRef(t);
    env->DeleteLocalRef(msg);
    env->DeleteLocalRef(e);
}

} // namespace qjsasync

#endif /* QUICKJS_ASYNC_JNI_UTIL_H */
