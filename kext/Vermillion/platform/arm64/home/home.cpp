//
//  home.cpp
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#if __arm64__

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IORegistryEntry.h>
#include <libkern/c++/OSData.h>
#include <uuid/uuid.h>

extern "C" {
#include "platform/shared/home/home.h"
}

#define PREBOOT_HOME "/System/Volumes/Preboot/Vermillion"

boolean_t home_path(char *out, size_t size) {
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);

    if (chosen == NULL) {

        return FALSE;
    }

    OSObject *property = chosen->copyProperty("apfs-preboot-uuid");
    OSData *data = OSDynamicCast(OSData, property);
    boolean_t found = data != NULL && data->getLength() >= sizeof(uuid_string_t) - 1;

    if (found) {
        int length = snprintf(out, size, "%s/%.*s", PREBOOT_HOME, (int)sizeof(uuid_string_t) - 1, (const char *)data->getBytesNoCopy());

        found = length > 0 && (size_t)length < size;
    }

    OSSafeReleaseNULL(property);
    chosen->release();

    return found;
}

#endif
