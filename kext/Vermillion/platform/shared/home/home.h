//
//  home.h
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#ifndef VERMILLION_HOME_H
#define VERMILLION_HOME_H

#include <mach/boolean.h>
#include <stddef.h>

#define HOME_PATH_MAX 128

boolean_t home_path(char *out, size_t size);

#endif
