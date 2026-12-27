//
//  procs.h
//  Vermillion
//
//  Created by Requis on 25/12/26.
//

#ifndef VERMILLION_PROCS_H
#define VERMILLION_PROCS_H

void procs_drop_dead(int (*next)(int after), void (*drop)(int pid));

#endif
