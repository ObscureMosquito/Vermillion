//
//  translation.c
//  Vermillion
//
//  Created by Requis on 22/12/26.
//

#if __arm64__

#include "platform/shared/translation/translation.h"

boolean_t translation_for_cputype(cpu_type_t cputype) {
    return cputype == CPU_TYPE_X86_64;
}

#endif
