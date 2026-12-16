# ============================================================================
# wrapper-android/src/main/CMakeLists.txt
# 构建 quickjs-android-wrapper 共享库：
#   - 引擎 + 全部扩展模块 + 第三方库（BoringSSL/wasm3/sqlite3/zlib/lexbor）
#     统一来自 native/quickjs/ext 的自包含静态库 qjs_engine
#   - JNI 层：native/cpp/ 下的 quickjs_isolate_jni.cpp、quickjs_interrupt.cpp（纯异步框架）
#   - Android 层：cpp/quickjs_android.cpp（stdout/stderr -> logcat 重定向）
# 注意：BoringSSL 源码编译需要 Go 工具链（>= 1.18）在构建机上可用，
#       或构建机安装系统 OpenSSL 作为回退。
# ============================================================================
cmake_minimum_required(VERSION 3.10.2)
project(quickjs-android-wrapper)

set(ANDROID_STL c++_static)

set(PROJ_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../../..)
set(EXT_DIR ${PROJ_ROOT}/native/quickjs/ext)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ---- 引擎自包含静态库（含 QuickJS 核心 / 扩展模块 / wasm3 / sqlite3 / zlib / lexbor / BoringSSL）----
add_subdirectory(${EXT_DIR} ${CMAKE_BINARY_DIR}/qjs_engine EXCLUDE_FROM_ALL)

# ---- JNI 层源码（纯异步框架）----
# P2: 显式列表替代 file(GLOB)——GLOB 在配置期求值，新增/删除源文件不会
# 触发重新配置，导致漏编新文件或引用已删除文件（CMake 官方不建议 GLOB 收集源码）。
# 已清理同步框架（QuickJSContext 系列），仅保留父子上下文 + 事件循环真异步层（QuickJSIsolate）。
set(jni_src
        ${PROJ_ROOT}/native/cpp/quickjs_interrupt.cpp
        ${PROJ_ROOT}/native/cpp/quickjs_isolate_jni.cpp
        # 32 位 ABI 补齐 compiler-rt 缺失的 __fixdfti / __floattidf（64 位自动空编译）
        ${PROJ_ROOT}/native/cpp/qjs_int128_builtins.c
        )
# ---- Android stdout/stderr -> logcat 重定向 ----
set(android_src
        cpp/quickjs_android.cpp
        )

add_library(quickjs-android-wrapper SHARED ${jni_src} ${android_src})

target_link_libraries(quickjs-android-wrapper PRIVATE qjs_engine)
# qjs_engine 的 INTERFACE 已含 ssl/crypto、m、dl、log（Android 自动附加）

# ---- 平台宏 ----
string(TOLOWER ${CMAKE_SYSTEM_NAME} JS_PLATFORM)
message(STATUS "JS_PLATFORM: ${JS_PLATFORM}")
target_compile_definitions(quickjs-android-wrapper PRIVATE JS__PLATFORM="${JS_PLATFORM}" IS_ANDROID=TRUE)

# ---------- 警告开关 ----------
set(quickjs_cflags -Wall)
list(APPEND quickjs_cflags
     -Wno-array-bounds
     -Wno-unused-variable
     -Wno-implicit-const-int-float-conversion)   # Android NDK 需要

# ---------- Android优化配置 ----------
if(CMAKE_SYSTEM_NAME STREQUAL "Android")
    # 编译阶段：性能优化 + 体积优化
    # 使用 -O2 而非 -O3：解释器循环在 -O2 下指令更紧凑，L1 指令缓存命中率更高
    # -fno-strict-aliasing 必须开启：__js_rc 的指针类型转换违反严格别名规则
    target_compile_options(quickjs-android-wrapper PRIVATE
        -O2                          # 优化级别（-O2 + LTO 优于 -O3）
        -flto=thin
        -Wno-format-truncation
        -Wno-stringop-overflow
        -fno-strict-aliasing
        -fvisibility=hidden
        -ffunction-sections
        -fdata-sections
    )
    # 链接阶段：体积优化
    target_link_options(quickjs-android-wrapper PRIVATE
        -Wl,--gc-sections           # 移除未使用的代码段
        -Wl,--exclude-libs,ALL      # 不导出静态库符号
        -Wl,--strip-all
        -Wl,-z,max-page-size=16384  # 优化内存页大小
        -flto=thin
        -O2
    )
endif()
# 最后把警告开关也附加上
target_compile_options(quickjs-android-wrapper PRIVATE ${quickjs_cflags})
