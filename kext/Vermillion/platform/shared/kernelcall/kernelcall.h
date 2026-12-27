//
//  kernelcall.h
//  Vermillion
//
//  Created by Requis on 25/12/26.
//

#ifndef VERMILLION_KERNELCALL_H
#define VERMILLION_KERNELCALL_H

typedef void (*kernelcall_fn)(void *arg);

void kernelcall_init(void);
void kernelcall_run(kernelcall_fn work, void *arg);

#endif
