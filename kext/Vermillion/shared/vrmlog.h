//
//  vrmlog.h
//  Vermillion
//
//  Created by Requis on 24/8/26.
//

#ifndef VERMILLION_VRMLOG_H
#define VERMILLION_VRMLOG_H

#include <IOKit/IOLib.h>

#define VRMLOG(format, ...) \
    do { \
        IOLog("Vermillion [%s:%d]: " format "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } while (0)

#if DEBUG
#define VRMLOG_TRACE 1
#else
#define VRMLOG_TRACE 0
#endif

#define VRMTRACE(format, ...) \
    do { \
        if (VRMLOG_TRACE) { \
            VRMLOG(format, ##__VA_ARGS__); \
        } \
    } while (0)

#endif
