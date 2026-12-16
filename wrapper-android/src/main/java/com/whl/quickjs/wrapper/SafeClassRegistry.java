/*
 * SafeClassRegistry.java - 方案3（黑名单版）：高危类/方法过滤的 importClass。
 *
 * 安全模型从"严格白名单"反转为"默认允许 + 黑名单拒绝 + 四层防绕过"：
 *   1) 类黑名单：高危类按全限定名 / 包名前缀拒绝（Runtime / ProcessBuilder /
 *      ClassLoader / java.lang.reflect.* / java.lang.invoke.* / javax.script.* 等）；
 *   2) 方法黑名单：全局高危方法名（exec/exit/forName/getClass/invoke/
 *      setAccessible/loadLibrary/...）在**最终字符串**上匹配 —— 无论 JS 侧用
 *      'ex'+'ec' 还是 '\u0065xec' 拼接，到 Java 侧已是完整名，一律命中拒绝；
 *   3) 类型级封锁：任何 Class/ClassLoader/Method/Field/Constructor/MethodHandle/
 *      VarHandle/Process/Unsafe 等"句柄类型"不得作为方法返回值或形参出现 ——
 *      从根上切断 "obj.getClass() → getClassLoader() → loadClass() → invoke()" 反射自举链；
 *   4) 运行时结果检查：声明返回 Object 但实际返回句柄对象（如反射产物）也在返回前拦截。
 *
 * 架构要点：
 *   - install() 注入一段 bootstrap JS，importClass/类对象在 **JS 侧**生成，
 *     Java 回调 __safeSpec 只返回"已过滤的方法名清单"(纯数据)，杜绝在 native 回调内
 *     重入 evaluate（native 持锁时重入有风险）；
 *   - 所有 __safeCallStatic/__safeNew/__safeCallInstance 入口都实时重跑四层校验，
 *     即便 JS 篡改类对象、绕过 importClass 直调底层函数也过不了校验；
 *   - 全程数据直通，不向 JS 暴露 Java 对象引用或 JSRef 句柄（零泄露面）。
 *
 * JS 用法（install 后）：
 *   importClass('java.util.Base64','B64');      // 非黑名单 → 生成 B64 类对象
 *   B64.getEncoder().encodeToString(bytes);    // 反射调用（返回类型非句柄即可）
 *   __safeCallStatic('java.lang.Math','abs',-5);// 也可直调，仍受四层校验
 *   var h=__safeNew('Pojo','x');                // 受控实例
 *   __safeCallInstance(h,'getValue');
 *   __safeRelease(h);                           // 显式释放（幂等）
 *
 * 任何黑名单命中都抛 QuickJSException（JS 可 try/catch），引擎不崩。
 */
package com.whl.quickjs.wrapper;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/** 黑名单受限的 Java 类导入桥。纯 Java 实现，零 native 改动。 */
public final class SafeClassRegistry {

    /* ---------- 默认黑名单（构建时不可变，调用方可追加） ---------- */

    /** 精确类名黑名单：RCE / 反射自举 / 进程 / 脚本引擎 / 类加载 核心类。 */
    private static final Set<String> DEFAULT_BLOCKED_CLASSES = unmodifiableSetOf(
            "java.lang.Runtime",
            "java.lang.Process",
            "java.lang.ProcessBuilder",
            "java.lang.ProcessHandle",
            "java.lang.System",
            "java.lang.Class",
            "java.lang.ClassLoader",
            "java.lang.Module",
            "java.lang.ModuleLayer",
            "java.lang.invoke.MethodHandles",
            "java.lang.invoke.MethodHandle",
            "java.lang.invoke.VarHandle",
            "javax.script.ScriptEngineManager",
            "javax.naming.InitialContext",
            "java.security.AccessController",   // 提权
            "sun.misc.Unsafe"
    );

    /** 包名前缀黑名单：整个高危包一次封死，避免类名变体绕过。 */
    private static final Set<String> DEFAULT_BLOCKED_PREFIXES = unmodifiableSetOf(
            "java.lang.reflect.",
            "java.lang.invoke.",
            "java.lang.management.",   // JVM 管理 MBean 自举面（Android 无此包，仅桌面生效）
            "javax.script.",
            "javax.naming.",
            "java.rmi.",
            "jdk.internal.",
            "sun.",
            "com.sun."
    );

    /** 全局高危方法名黑名单（最终字符串匹配，拼接/unicode 混淆无效）。 */
    private static final Set<String> DEFAULT_BLOCKED_METHODS = unmodifiableSetOf(
            "getClass",             // 反射自举入口
            "forName",              // 类加载
            "loadClass",
            "defineClass",
            "findClass",
            "getDeclaredMethod", "getDeclaredMethods",
            "getDeclaredField",  "getDeclaredFields",
            "getDeclaredConstructor", "getDeclaredConstructors",
            "getMethod", "getMethods", "getField", "getFields",
            "getConstructor", "getConstructors",
            "getClassLoader",
            "getSystemClassLoader",
            "invoke",               // Method.invoke
            "setAccessible",
            "exec", "exec0",        // Runtime.exec
            "getRuntime",           // Runtime 单例入口
            "exit", "halt",         // System.exit / Runtime.halt
            "load", "loadLibrary",  // System.load / loadLibrary
            "newInstance",          // Class/Constructor.newInstance
            "getSuperclass",        // 类图遍历
            "getProtectionDomain", "getDeclaringClass", "getEnclosingClass", // 类图遍历
            "getProperties", "getenv", "setProperty", "clearProperty",      // 系统属性/环境
            "addShutdownHook",      // 进程生命周期
            "getUnsafe",            // Unsafe 单例
            "getEngineByName", "getEngineByExtension", "getEngineByMimeType", // 脚本引擎
            "eval",                 // ScriptEngine.eval
            "lookup", "findVirtual", "findStatic", "findSpecial", "unreflect", // MethodHandles
            "newProxyInstance"      // 动态代理自举
    );

    /** 句柄类型封锁：这些类型不得作为返回值/形参出现，切断反射与进程链。 */
    private static final Set<Class<?>> DEFAULT_FORBIDDEN_TYPES = buildForbiddenTypes();

    private static Set<Class<?>> buildForbiddenTypes() {
        Set<Class<?>> s = new HashSet<Class<?>>();
        s.add(Class.class);
        s.add(ClassLoader.class);
        s.add(java.lang.reflect.Member.class);          // Method/Field/Constructor
        s.add(java.lang.reflect.AccessibleObject.class);
        // 以下类型在低版本 Android 上不存在：java.lang.reflect.Parameter /
        // java.lang.invoke.* 为 API 26（VarHandle 为 API 28），java.lang.management
        // 整个包在 Android 上从未提供。类字面量会编成 ldc，在 <clinit> 内解析失败，
        // 首次表现为 ExceptionInInitializerError（cause 为 NoClassDefFoundError），
        // 之后为 NoClassDefFoundError: Could not initialize class，引擎再也起不来。
        // 故改为按名解析、缺失即跳过。封锁意图不丢：前者由 DEFAULT_BLOCKED_PREFIXES
        // 的 java.lang.reflect. / java.lang.invoke. / java.lang.management. 兜住，
        // 且脚本本就拿不到不存在的类。
        addIfPresent(s, "java.lang.reflect.Parameter");
        addIfPresent(s, "java.lang.invoke.MethodHandle");
        addIfPresent(s, "java.lang.invoke.VarHandle");
        addIfPresent(s, "java.lang.invoke.MethodHandles$Lookup");
        s.add(Process.class);
        s.add(ProcessBuilder.class);
        s.add(Runtime.class);
        addIfPresent(s, "java.lang.management.ManagementFactory"); // Android 无此包 → 跳过
        addIfPresent(s, "sun.misc.Unsafe");
        return Collections.unmodifiableSet(s);
    }

    /** 按名解析封锁类型：运行环境未提供该类型时跳过，不阻断引擎初始化。 */
    private static void addIfPresent(Set<Class<?>> set, String className) {
        try {
            set.add(Class.forName(className, false, SafeClassRegistry.class.getClassLoader()));
        } catch (Throwable ignored) {
            // 旧 Android 缺该类属预期情况
        }
    }

    /* ---------- 实例状态 ---------- */

    private final QuickJSIsolate iso;
    private final long contextHandle;

    /** 调用方追加的黑名单（与默认合并）。 */
    private final Set<String> blockedClasses = ConcurrentHashMap.newKeySet();
    private final Set<String> blockedPrefixes = ConcurrentHashMap.newKeySet();
    private final Set<String> blockedMethods = ConcurrentHashMap.newKeySet();
    private final Set<Class<?>> forbiddenTypes = ConcurrentHashMap.newKeySet();

    /** 调用方显式放行的类（从黑名单中豁免；仍受方法黑名单 + 类型封锁约束）。 */
    private final Set<String> permittedClasses = ConcurrentHashMap.newKeySet();

    /** 类缓存：全限定名 → Class，避免重复 Class.forName。 */
    private final Map<String, Class<?>> classCache = new ConcurrentHashMap<String, Class<?>>();

    /** 预置别名：alias → 全限定名（register 的便捷映射；install 时预生成，黑名单类拒绝注册）。 */
    private final Map<String, String> aliases = new ConcurrentHashMap<String, String>();

    /** 受控实例表：句柄 → 实例对象。 */
    private final Map<Integer, Object> instances = new ConcurrentHashMap<Integer, Object>();
    private final AtomicInteger nextHandle = new AtomicInteger(1);
    private volatile boolean closed = false;

    /** bootstrap JS：定义 importClass/类对象工厂，全部走底层 __black_* 回调（回调内不 evaluate）。 */
    private static final String BOOTSTRAP =
            "(function(){var g=globalThis;"
          + "g.importClass=function(name,alias){"
          +   "var spec=JSON.parse(__black_spec(String(name)));"
          +   "if(!spec.ok)throw new Error(spec.err);"
          +   "var a=alias||spec.alias,obj={};"
          +   "for(var i=0;i<spec.methods.length;i++){"
          +     "(function(mn){obj[mn]=function(){return __black_callStatic("
          +       "String(name),mn,...arguments);};})(spec.methods[i]);"
          +   "}"
          +   "g[a]=obj;return true;"
          + "};"
          + "g.__safeCallStatic=function(a,m){return __black_callStatic("
          +   "String(a),String(m),...Array.prototype.slice.call(arguments,2));};"
          + "g.__safeNew=function(a){return __black_new("
          +   "String(a),...Array.prototype.slice.call(arguments,1));};"
          + "g.__safeCallInstance=function(h,m){return __black_callInstance("
          +   "h,String(m),...Array.prototype.slice.call(arguments,2));};"
          + "g.__safeRelease=function(h){return __black_release(h);};"
          + "})();";

    public SafeClassRegistry(QuickJSIsolate iso, long contextHandle) {
        if (iso == null) throw new NullPointerException("iso");
        this.iso = iso;
        this.contextHandle = contextHandle;
        this.blockedClasses.addAll(DEFAULT_BLOCKED_CLASSES);
        this.blockedPrefixes.addAll(DEFAULT_BLOCKED_PREFIXES);
        this.blockedMethods.addAll(DEFAULT_BLOCKED_METHODS);
        this.forbiddenTypes.addAll(DEFAULT_FORBIDDEN_TYPES);
    }

    /* ---------- 调用方可选的黑白名单配置 ---------- */

    /** 追加精确类名到黑名单。 */
    public SafeClassRegistry denyClass(String className) {
        checkOpen();
        if (className == null || className.isEmpty()) throw new IllegalArgumentException("className");
        blockedClasses.add(className);
        permittedClasses.remove(className);
        return this;
    }

    /** 追加整个包名前缀到黑名单。 */
    public SafeClassRegistry denyPackage(String prefix) {
        checkOpen();
        if (prefix == null || prefix.isEmpty()) throw new IllegalArgumentException("prefix");
        blockedPrefixes.add(prefix.endsWith(".") ? prefix : prefix + ".");
        return this;
    }

    /** 追加全局高危方法名到黑名单。 */
    public SafeClassRegistry denyMethod(String methodName) {
        checkOpen();
        if (methodName == null || methodName.isEmpty()) throw new IllegalArgumentException("methodName");
        blockedMethods.add(methodName);
        return this;
    }

    /** 追加句柄类型封锁（其子类一并封锁）。 */
    public SafeClassRegistry forbidType(Class<?> type) {
        checkOpen();
        if (type == null) throw new IllegalArgumentException("type");
        forbiddenTypes.add(type);
        return this;
    }

    /** 放行指定类（仅豁免类黑名单；方法黑名单与类型封锁仍生效）。 */
    public SafeClassRegistry permitClass(String className) {
        checkOpen();
        if (className == null || className.isEmpty()) throw new IllegalArgumentException("className");
        permittedClasses.add(className);
        return this;
    }

    /** 当前类黑名单快照（诊断/测试用）。 */
    public Set<String> blockedClasses() {
        Set<String> s = new LinkedHashSet<String>(blockedClasses);
        return Collections.unmodifiableSet(s);
    }

    /** 当前方法黑名单快照（诊断/测试用）。 */
    public Set<String> blockedMethods() {
        return Collections.unmodifiableSet(new LinkedHashSet<String>(blockedMethods));
    }

    /* ---------- 别名注册（兼容旧 API；黑名单类拒绝注册） ---------- */

    /** 以类简名作别名预注册。黑名单类会被拒绝（fail-fast）。 */
    public SafeClassRegistry register(Class<?> clazz) {
        return register(clazz.getSimpleName(), clazz);
    }

    /** 以指定别名预注册类；install 时预生成类对象。黑名单类会被拒绝。 */
    public SafeClassRegistry register(String alias, Class<?> clazz) {
        checkOpen();
        if (alias == null || alias.isEmpty() || clazz == null) {
            throw new IllegalArgumentException("alias/clazz must not be null");
        }
        String deny = classDenyReason(clazz);
        if (deny != null) throw new QuickJSException("register denied: " + deny);
        aliases.put(alias, clazz.getName());
        classCache.put(clazz.getName(), clazz);
        return this;
    }

    /** 预置别名快照（诊断/测试用）。 */
    public Set<String> allowedAliases() {
        return Collections.unmodifiableSet(new LinkedHashSet<String>(aliases.keySet()));
    }

    /* ---------- 安装 ---------- */

    /**
     * 安装桥接函数与 bootstrap 到目标 context。重复调用幂等（覆盖同名函数）。
     * 类对象在 JS 侧生成，Java 回调仅返回纯数据，避免回调内重入 evaluate。
     */
    public void install() {
        checkOpen();
        iso.registerFunction(contextHandle, "__black_spec", args -> spec(args));
        iso.registerFunction(contextHandle, "__black_callStatic", args -> callStatic(args));
        iso.registerFunction(contextHandle, "__black_new", args -> newInstance(args));
        iso.registerFunction(contextHandle, "__black_callInstance", args -> callInstance(args));
        iso.registerFunction(contextHandle, "__black_release", args -> release(args));
        iso.evaluate(contextHandle, BOOTSTRAP, "safe-class-bootstrap.js");
        /* 预置别名类对象：通过 __black_spec 拿清单后在 JS 侧构造，不重入 evaluate */
        for (Map.Entry<String, String> e : aliases.entrySet()) {
            iso.evaluate(contextHandle, preloadAliasScript(e.getKey(), e.getValue()),
                    "safe-alias-" + e.getKey() + ".js");
        }
    }

    private static String preloadAliasScript(String alias, String className) {
        return "importClass(" + jsQuote(className) + "," + jsQuote(alias) + ");";
    }

    /* ---------- Java 回调（JS 不可见，全部经 bootstrap 转发） ---------- */

    /** __black_spec：返回类的安全静态清单（JSON 纯数据），错误以 JSON 返回不抛，便于 JS try/catch。 */
    private Object spec(Object[] args) {
        String id = args.length > 0 ? String.valueOf(args[0]) : "";
        Class<?> clazz = null;
        String err = null;
        try {
            clazz = resolveClass(id);
            String deny = classDenyReason(clazz);
            if (deny != null) err = deny;
        } catch (QuickJSException e) {
            err = e.getMessage();
        } catch (Throwable t) {
            err = "cannot resolve class '" + id + "': " + t;
        }
        if (err != null) return jsonSpecError(err);

        Set<String> methods = new LinkedHashSet<String>();
        for (Method m : clazz.getMethods()) {
            if (!Modifier.isStatic(m.getModifiers())) continue;
            if (!isMethodAccessible(m)) continue;
            methods.add(m.getName());
        }
        String alias = simpleName(clazz);
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"ok\":true,\"alias\":").append(jsonQuote(alias))
          .append(",\"methods\":[");
        boolean first = true;
        for (String m : methods) {
            if (!first) sb.append(',');
            first = false;
            sb.append(jsonQuote(m));
        }
        sb.append("]}");
        return sb.toString();
    }

    /** __black_callStatic：四层校验 → 重载分发 → 反射静态调用。 */
    private Object callStatic(Object[] args) {
        if (args.length < 2) throw new QuickJSException("callStatic requires (class, method, ...)");
        String id = String.valueOf(args[0]);
        String methodName = String.valueOf(args[1]);
        Class<?> clazz = resolveClass(id);
        requireClassAllowed(clazz);
        requireMethodAllowed(methodName);
        Object[] callArgs = tail(args, 2);
        List<OverloadDispatcher.Candidate> cands = candidates(clazz, methodName, true);
        if (cands.isEmpty()) {
            throw new QuickJSException("No accessible public static method " + methodName
                    + " on " + clazz.getName() + " (missing or filtered by blacklist)");
        }
        Method chosen = OverloadDispatcher.resolve(cands, callArgs);
        if (chosen == null) {
            throw new QuickJSException("No overload of " + clazz.getName() + "." + methodName
                    + " matches args: " + Arrays.toString(callArgs));
        }
        return checkResult(invoke(chosen, null, callArgs), chosen);
    }

    /** __black_new：类校验 → 构造器分发 → 受控实例表登记，返回句柄。 */
    private Object newInstance(Object[] args) {
        if (args.length < 1) throw new QuickJSException("new requires (class, ...)");
        String id = String.valueOf(args[0]);
        Class<?> clazz = resolveClass(id);
        requireClassAllowed(clazz);
        Object[] ctorArgs = tail(args, 1);
        Constructor<?> chosen = chooseConstructor(clazz, ctorArgs);
        if (chosen == null) {
            throw new QuickJSException("No accessible constructor of " + clazz.getName()
                    + " matches args: " + Arrays.toString(ctorArgs));
        }
        Object obj = invokeCtor(chosen, ctorArgs);
        if (isForbiddenRuntime(obj)) {
            throw new QuickJSException("constructor of " + clazz.getName()
                    + " produced forbidden handle type: " + obj.getClass().getName());
        }
        int handle = nextHandle.getAndIncrement();
        instances.put(Integer.valueOf(handle), obj);
        return Integer.valueOf(handle);
    }

    /** __black_callInstance：句柄定位 + 四层校验 → 反射实例调用。 */
    private Object callInstance(Object[] args) {
        if (args.length < 2) throw new QuickJSException("callInstance requires (handle, method, ...)");
        int handle = ((Number) args[0]).intValue();
        String methodName = String.valueOf(args[1]);
        Object obj = instances.get(Integer.valueOf(handle));
        if (obj == null) throw new QuickJSException("Invalid/released instance handle: " + handle);
        requireClassAllowed(obj.getClass());
        requireMethodAllowed(methodName);
        Object[] callArgs = tail(args, 2);
        List<OverloadDispatcher.Candidate> cands = candidates(obj.getClass(), methodName, false);
        if (cands.isEmpty()) {
            throw new QuickJSException("No accessible public method " + methodName
                    + " on instance " + handle + " (missing or filtered by blacklist)");
        }
        Method chosen = OverloadDispatcher.resolve(cands, callArgs);
        if (chosen == null) {
            throw new QuickJSException("No overload of " + methodName + " matches args: "
                    + Arrays.toString(callArgs));
        }
        return checkResult(invoke(chosen, obj, callArgs), chosen);
    }

    /** __black_release：幂等释放受控实例。 */
    private Object release(Object[] args) {
        if (args.length < 1) return Boolean.FALSE;
        int handle = ((Number) args[0]).intValue();
        return instances.remove(Integer.valueOf(handle)) != null;
    }

    /** 释放全部受控实例（isolate close 前调用；幂等）。 */
    public void close() {
        if (closed) return;
        closed = true;
        instances.clear();
    }

    /** 当前受控实例数（诊断/测试用）。 */
    public int instanceCount() { return instances.size(); }

    /* ---------- 四层防护核心 ---------- */

    /** 第1层：类黑名单（精确 + 前缀），permitted 可豁免。 */
    private String classDenyReason(Class<?> clazz) {
        String name = clazz.getName();
        if (permittedClasses.contains(name)) return null;
        for (String p : blockedPrefixes) {
            if (name.startsWith(p)) {
                return "Access denied: class '" + name + "' matches blacklisted prefix '" + p + "'";
            }
        }
        if (blockedClasses.contains(name)) {
            return "Access denied: class '" + name + "' is blacklisted";
        }
        if (isForbiddenType(clazz)) {
            return "Access denied: class '" + name + "' is a forbidden handle type";
        }
        return null;
    }

    private void requireClassAllowed(Class<?> clazz) {
        String deny = classDenyReason(clazz);
        if (deny != null) throw new QuickJSException(deny);
    }

    /** 第2层：方法名黑名单（最终字符串；拼接/unicode 到此已还原为完整名）。 */
    private void requireMethodAllowed(String methodName) {
        if (blockedMethods.contains(methodName)) {
            throw new QuickJSException("Access denied: method '" + methodName
                    + "' is blacklisted (dangerous)");
        }
    }

    /**
     * 第3层：方法准入 —— 返回类型/形参含句柄类型则整个方法过滤。
     * 同时拦截方法名黑名单，双保险（spec 与实时调用共用）。
     */
    private boolean isMethodAccessible(Method m) {
        if (blockedMethods.contains(m.getName())) return false;
        if (isForbiddenType(m.getReturnType())) return false;
        for (Class<?> p : m.getParameterTypes()) {
            if (isForbiddenType(p)) return false;
        }
        return true;
    }

    /** 第4层：运行时结果检查 —— 声明 Object 但实际返回句柄对象也拦。 */
    private Object checkResult(Object value, Method m) {
        if (value != null && isForbiddenRuntime(value)) {
            throw new QuickJSException("Access denied: " + m.getName()
                    + " returned forbidden handle type: " + value.getClass().getName());
        }
        return value;
    }

    private boolean isForbiddenRuntime(Object value) {
        if (value == null) return false;
        Class<?> c = value.getClass();
        for (Class<?> f : forbiddenTypes) {
            if (f.isAssignableFrom(c)) return true;
        }
        return false;
    }

    private boolean isForbiddenType(Class<?> t) {
        if (t == null || t == void.class || t.isPrimitive()) return false;
        for (Class<?> f : forbiddenTypes) {
            if (f.isAssignableFrom(t)) return true;
        }
        return false;
    }

    /* ---------- 重载 / 反射工具 ---------- */

    private List<OverloadDispatcher.Candidate> candidates(Class<?> clazz, String name, boolean staticOnly) {
        List<OverloadDispatcher.Candidate> out = new ArrayList<OverloadDispatcher.Candidate>();
        for (Method m : clazz.getMethods()) {
            if (!m.getName().equals(name)) continue;
            if (staticOnly != Modifier.isStatic(m.getModifiers())) continue;
            if (!isMethodAccessible(m)) continue;
            out.add(new OverloadDispatcher.Candidate(m, m.getParameterTypes(), false));
        }
        return out;
    }

    /** 构造器选择：形参数量 + OverloadDispatcher.typeScore 总分；屏蔽句柄形参构造器。 */
    private Constructor<?> chooseConstructor(Class<?> clazz, Object[] args) {
        Constructor<?> best = null;
        int bestScore = Integer.MIN_VALUE;
        for (Constructor<?> c : clazz.getConstructors()) {
            Class<?>[] formals = c.getParameterTypes();
            if (formals.length != args.length) continue;
            boolean safe = true;
            for (Class<?> f : formals) {
                if (isForbiddenType(f)) { safe = false; break; }
            }
            if (!safe) continue;
            int score = 0;
            boolean ok = true;
            for (int i = 0; i < formals.length; i++) {
                int s = OverloadDispatcher.typeScore(args[i], formals[i]);
                if (s < 0) { ok = false; break; }
                score += s;
            }
            if (ok && score > bestScore) { bestScore = score; best = c; }
        }
        return best;
    }

    private static Object invoke(Method m, Object target, Object[] args) {
        try {
            Object value = m.invoke(target, QuickJSIsolate.adaptArgs(m.getParameterTypes(), args));
            /* 运行时结果检查在调用方通过 checkResult 完成（需要 m 上下文） */
            return value;
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable c = e.getCause();
            if (c instanceof RuntimeException) throw (RuntimeException) c;
            throw new QuickJSException(m.getName() + " threw: " + c);
        } catch (IllegalAccessException e) {
            throw new QuickJSException("Access denied: " + m.getName() + " - " + e.getMessage());
        }
    }

    private static Object invokeCtor(Constructor<?> c, Object[] args) {
        try {
            return c.newInstance(QuickJSIsolate.adaptArgs(c.getParameterTypes(), args));
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException) throw (RuntimeException) cause;
            throw new QuickJSException("constructor threw: " + cause);
        } catch (ReflectiveOperationException e) {
            throw new QuickJSException("constructor failed: " + e.getMessage());
        }
    }

    /** 解析类标识：别名 → 全限定名，再查缓存 / Class.forName（含 TCCL 回退）。 */
    private Class<?> resolveClass(String id) {
        if (id == null || id.isEmpty()) throw new QuickJSException("empty class name");
        if (id.length() > 256) throw new QuickJSException("class name too long: " + id);
        String className = aliases.get(id);
        if (className == null) className = id;
        Class<?> c = classCache.get(className);
        if (c != null) return c;
        try {
            c = Class.forName(className);
        } catch (ClassNotFoundException e1) {
            try {
                ClassLoader cl = Thread.currentThread().getContextClassLoader();
                if (cl != null) c = Class.forName(className, false, cl);
                else throw e1;
            } catch (ClassNotFoundException e2) {
                throw new QuickJSException("class not found: " + id);
            }
        }
        if (c == null) throw new QuickJSException("class not found: " + id);
        classCache.put(className, c);
        return c;
    }

    private static Object[] tail(Object[] args, int from) {
        Object[] out = new Object[args.length - from];
        System.arraycopy(args, from, out, 0, out.length);
        return out;
    }

    private static String simpleName(Class<?> clazz) {
        String n = clazz.getName();
        int dot = n.lastIndexOf('.');
        return dot >= 0 ? n.substring(dot + 1) : n;
    }

    private void checkOpen() {
        if (closed) throw new QuickJSException("SafeClassRegistry has been closed");
    }

    private static String jsonSpecError(String err) {
        return "{\"ok\":false,\"err\":" + jsonQuote(err) + "}";
    }

    private static String jsQuote(String s) {
        return jsonQuote(s);
    }

    private static String jsonQuote(String s) {
        StringBuilder b = new StringBuilder(s.length() + 2).append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.append('"').toString();
    }

    private static Set<String> unmodifiableSetOf(String... items) {
        return Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(items)));
    }
}
