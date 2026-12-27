//
//  translated.h
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#ifndef VERMILLION_TRANSLATED_H
#define VERMILLION_TRANSLATED_H

#include <stdbool.h>
#include <stdint.h>

#include "image.h"

bool hook_translated(uint8_t *target, void *replace, const struct function *function, void **result);

#endif
