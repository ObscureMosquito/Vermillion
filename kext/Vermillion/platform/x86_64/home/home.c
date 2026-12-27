//
//  home.c
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#if __x86_64__

#include <string.h>

#include "platform/shared/home/home.h"

boolean_t home_path(char *out, size_t size) {
    return strlcpy(out, "/Library/Vermillion", size) < size;
}

#endif
