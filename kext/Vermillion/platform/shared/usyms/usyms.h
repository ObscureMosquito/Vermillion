//
//  usyms.h
//  Vermillion
//
//  Created by Requis on 15/12/26.
//

#ifndef VERMILLION_USYMS_H
#define VERMILLION_USYMS_H

#include <mach/boolean.h>
#include <stddef.h>
#include <stdint.h>

boolean_t usyms_find_export(const uint8_t *buf, size_t size, const char *symbol, uint64_t *out);

#endif
