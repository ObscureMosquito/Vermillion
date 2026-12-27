//
//  substrate.h
//  Vermillion
//
//  Created by Requis on 18/12/26.
//

#ifndef VERMILLION_SUBSTRATE_H
#define VERMILLION_SUBSTRATE_H

#include <stddef.h>
#include <objc/runtime.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef const void *MSImageRef;

MSImageRef MSGetImageByName(const char *file);
void *MSFindSymbol(MSImageRef image, const char *name);
void MSHookFunction(void *symbol, void *replace, void **result);
void MSHookMemory(void *target, const void *data, size_t size);
void MSHookMessageEx(Class cls, SEL name, IMP replace, IMP *result);

#ifdef __cplusplus
}

template <typename T>
static inline T &MSHookIvar(id object, const char *name) {
    Ivar ivar = class_getInstanceVariable(object_getClass(object), name);
#if __has_feature(objc_arc)
    void *base = (__bridge void *)object;
#else
    void *base = (void *)object;
#endif
    void *address = ivar ? (char *)base + ivar_getOffset(ivar) : NULL;

    return *reinterpret_cast<T *>(address);
}
#endif

#endif
