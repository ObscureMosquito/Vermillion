//
//  message.c
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#include <stdbool.h>
#include <stdint.h>

#include <dlfcn.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <ptrauth.h>

#include "relay.h"
#include "substrate.h"

#define EXPORT __attribute__((visibility("default")))

struct runtime {
    Method (*get_instance_method)(Class cls, SEL name);
    Class (*get_superclass)(Class cls);
    IMP (*get_class_implementation)(Class cls, SEL name);
    IMP (*get_implementation)(Method method);
    IMP (*set_implementation)(Method method, IMP imp);
    const char *(*get_types)(Method method);
    BOOL (*add_method)(Class cls, SEL name, IMP imp, const char *types);
    bool ready;
};

struct inherited {
    Class parent;
    SEL name;
};

static struct runtime g_runtime;

extern void vrm_call_inherited(void);

__attribute__((used, visibility("hidden"))) IMP vrm_find_inherited(const struct inherited *method) {
    return g_runtime.get_class_implementation(method->parent, method->name);
}

#if defined(__arm64__)

struct stub {
    uint32_t code[4];
    const struct inherited *method;
    uintptr_t handler;
    struct inherited inherited;
};

static struct stub build_stub(const struct stub *place) {
    uintptr_t handler = (uintptr_t)ptrauth_strip((void *)vrm_call_inherited, ptrauth_key_function_pointer);

    return (struct stub){ .code = { 0x58000091, 0x580000B0, 0xD61F0200, 0xD503201F }, .method = &place->inherited, .handler = handler };
}

#elif defined(__x86_64__)

struct __attribute__((packed)) stub {
    uint8_t load_method[2];
    const struct inherited *method;
    uint8_t jump[6];
    uintptr_t handler;
    struct inherited inherited;
};

static struct stub build_stub(const struct stub *place) {
    return (struct stub){ .load_method = { 0x49, 0xBB }, .method = (const void *)&place->inherited, .jump = { 0xFF, 0x25 }, .handler = (uintptr_t)vrm_call_inherited };
}

#else

struct __attribute__((packed)) stub {
    uint8_t load_method;
    const struct inherited *method;
    uint8_t jump;
    uintptr_t distance;
    struct inherited inherited;
};

static struct stub build_stub(const struct stub *place) {
    uintptr_t distance = (uintptr_t)vrm_call_inherited - (uintptr_t)&place->inherited;

    return (struct stub){ .load_method = 0xB8, .method = (const void *)&place->inherited, .jump = 0xE9, .distance = distance };
}

#endif

static void load_runtime(void) {
    g_runtime.get_instance_method = (Method (*)(Class, SEL))dlsym(RTLD_DEFAULT, "class_getInstanceMethod");
    g_runtime.get_superclass = (Class (*)(Class))dlsym(RTLD_DEFAULT, "class_getSuperclass");
    g_runtime.get_class_implementation = (IMP (*)(Class, SEL))dlsym(RTLD_DEFAULT, "class_getMethodImplementation");
    g_runtime.get_implementation = (IMP (*)(Method))dlsym(RTLD_DEFAULT, "method_getImplementation");
    g_runtime.set_implementation = (IMP (*)(Method, IMP))dlsym(RTLD_DEFAULT, "method_setImplementation");
    g_runtime.get_types = (const char *(*)(Method))dlsym(RTLD_DEFAULT, "method_getTypeEncoding");
    g_runtime.add_method = (BOOL (*)(Class, SEL, IMP, const char *))dlsym(RTLD_DEFAULT, "class_addMethod");
    g_runtime.ready = g_runtime.get_instance_method && g_runtime.get_superclass && g_runtime.get_class_implementation && g_runtime.get_implementation && g_runtime.set_implementation && g_runtime.get_types && g_runtime.add_method;
}

static struct stub *make_stub(Class parent, SEL name) {
    struct stub *place = relay_reserve(NULL);

    if (!place) {

        return NULL;
    }

    struct stub stub = build_stub(place);

    stub.inherited = (struct inherited){ .parent = parent, .name = name };

    return relay_write(place, &stub, sizeof(stub)) ? place : NULL;
}

static void hook_own(Method method, IMP replace, IMP *result) {
    if (result) {
        *result = g_runtime.get_implementation(method);
    }

    g_runtime.set_implementation(method, replace);
}

static bool hook_inherited(Class cls, SEL name, Method method, IMP replace, struct stub *stub, IMP *result) {
    if (stub) {
        *result = (IMP)ptrauth_sign_unauthenticated((void *)stub, ptrauth_key_function_pointer, 0);
    }

    return g_runtime.add_method(cls, name, replace, g_runtime.get_types(method));
}

EXPORT void MSHookMessageEx(Class cls, SEL name, IMP replace, IMP *result) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

    if (result) {
        *result = NULL;
    }

    if (!cls || !name || !replace) {

        return;
    }

    pthread_once(&once, load_runtime);

    if (!g_runtime.ready) {

        return;
    }

    Method method = g_runtime.get_instance_method(cls, name);

    if (!method) {

        return;
    }

    Class parent = g_runtime.get_superclass(cls);
    bool inherited = parent && g_runtime.get_instance_method(parent, name) == method;
    struct stub *stub = inherited && result ? make_stub(parent, name) : NULL;

    if (inherited && result && !stub) {

        return;
    }

    pthread_mutex_lock(&lock);

    bool added = inherited && hook_inherited(cls, name, method, replace, stub, result);

    if (!added) {
        hook_own(g_runtime.get_instance_method(cls, name), replace, result);
    }

    pthread_mutex_unlock(&lock);
}
