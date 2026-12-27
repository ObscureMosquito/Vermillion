//
//  image.h
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#ifndef VERMILLION_IMAGE_H
#define VERMILLION_IMAGE_H

#include <stdbool.h>
#include <stdint.h>

#include <mach-o/loader.h>
#include <mach-o/nlist.h>

#if __LP64__
#define IMAGE_MAGIC MH_MAGIC_64
#define IMAGE_LC_SEGMENT LC_SEGMENT_64
typedef struct mach_header_64 image_header_t;
typedef struct segment_command_64 image_segment_t;
typedef struct section_64 image_section_t;
typedef struct nlist_64 image_nlist_t;
#else
#define IMAGE_MAGIC MH_MAGIC
#define IMAGE_LC_SEGMENT LC_SEGMENT
typedef struct mach_header image_header_t;
typedef struct segment_command image_segment_t;
typedef struct section image_section_t;
typedef struct nlist image_nlist_t;
#endif

#ifndef LC_DYLD_EXPORTS_TRIE
#define LC_DYLD_EXPORTS_TRIE (0x33 | LC_REQ_DYLD)
#endif

#ifndef EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE
#define EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE 0x02
#endif

struct image_layout {
    uintptr_t slide;
    uintptr_t text_end;
    uintptr_t first_section;
    const uint8_t *linkedit;
    const struct symtab_command *symtab;
    uint32_t exports;
    uint32_t exports_size;
    const struct linkedit_data_command *starts;
    const uint8_t *unwind;
};

struct function {
    const image_header_t *image;
    uintptr_t start;
    uintptr_t end;
    bool exact;
    bool is_stub;
};

void read_layout(const image_header_t *mh, struct image_layout *layout);
const image_header_t *image_of(uintptr_t target);
struct function find_function(uintptr_t target);
void *find_implementation(const image_header_t *mh, uintptr_t stub);
void *plain_address(const void *pointer);

#endif
