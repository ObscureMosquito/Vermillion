//
//  image.c
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <dlfcn.h>
#include <mach-o/compact_unwind_encoding.h>
#include <mach-o/dyld.h>
#include <ptrauth.h>

#include "image.h"
#include "patch.h"
#include "substrate.h"

#define EXPORT __attribute__((visibility("default")))
#define LONGEST_FUNCTION 0x10000
#define ADDRESS_MASK 0x7FFFFFFFFFFFull

void *plain_address(const void *pointer) {
    return (void *)((uintptr_t)ptrauth_strip(pointer, ptrauth_key_function_pointer) & (uintptr_t)ADDRESS_MASK);
}

static void read_text(const image_header_t *mh, const image_segment_t *seg, struct image_layout *layout) {
    const image_section_t *sections = (const image_section_t *)(seg + 1);

    layout->slide = (uintptr_t)mh - (uintptr_t)seg->vmaddr;
    layout->text_end = (uintptr_t)mh + (uintptr_t)seg->vmsize;
    layout->first_section = layout->text_end;

    for (uint32_t i = 0; i < seg->nsects; i++) {
        uintptr_t start = layout->slide + (uintptr_t)sections[i].addr;

        if (start < layout->first_section) {
            layout->first_section = start;
        }

        if (strncmp(sections[i].sectname, "__unwind_info", sizeof(sections[i].sectname)) == 0) {
            layout->unwind = (const uint8_t *)start;
        }
    }
}

void read_layout(const image_header_t *mh, struct image_layout *layout) {
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    const image_segment_t *linkedit = NULL;

    memset(layout, 0, sizeof(*layout));

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const image_segment_t *seg = (const image_segment_t *)lc;

        if (lc->cmd == IMAGE_LC_SEGMENT && strcmp(seg->segname, "__TEXT") == 0) {
            read_text(mh, seg, layout);
        } else if (lc->cmd == IMAGE_LC_SEGMENT && strcmp(seg->segname, "__LINKEDIT") == 0) {
            linkedit = seg;
        } else if (lc->cmd == LC_SYMTAB) {
            layout->symtab = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_FUNCTION_STARTS) {
            layout->starts = (const struct linkedit_data_command *)lc;
        } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
            layout->exports = ((const struct linkedit_data_command *)lc)->dataoff;
            layout->exports_size = ((const struct linkedit_data_command *)lc)->datasize;
        } else if ((lc->cmd | LC_REQ_DYLD) == LC_DYLD_INFO_ONLY) {
            layout->exports = ((const struct dyld_info_command *)lc)->export_off;
            layout->exports_size = ((const struct dyld_info_command *)lc)->export_size;
        }

        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }

    if (linkedit && layout->text_end) {
        layout->linkedit = (const uint8_t *)(layout->slide + (uintptr_t)linkedit->vmaddr - (uintptr_t)linkedit->fileoff);
    }
}

static bool ends_with_path(const char *name, const char *file) {
    size_t name_len = strlen(name);
    size_t file_len = strlen(file);

    if (file_len >= name_len) {

        return false;
    }

    const char *tail = name + name_len - file_len;

    return strcmp(tail, file) == 0 && (file[0] == '/' || tail[-1] == '/');
}

EXPORT MSImageRef MSGetImageByName(const char *file) {
    if (!file || file[0] == '\0') {

        return NULL;
    }

    uint32_t count = _dyld_image_count();
    MSImageRef similar = NULL;

    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);

        if (!name) {
            continue;
        }

        if (strcmp(name, file) == 0) {

            return (MSImageRef)_dyld_get_image_header(i);
        }

        if (!similar && ends_with_path(name, file)) {
            similar = (MSImageRef)_dyld_get_image_header(i);
        }
    }

    return similar;
}

static void *resolve(void *address) {
    void *(*resolver)(void) = ptrauth_sign_unauthenticated(address, ptrauth_key_function_pointer, 0);

    return plain_address(resolver());
}

static uintptr_t read_uleb(const uint8_t **p, const uint8_t *limit) {
    uintptr_t value = 0;
    unsigned shift = 0;
    uint8_t byte = 0x80;

    while (*p < limit && (byte & 0x80) != 0) {
        byte = *(*p)++;
        value |= shift < sizeof(value) * 8 ? (uintptr_t)(byte & 0x7F) << shift : 0;
        shift += 7;
    }

    return value;
}

static const uint8_t *find_export(const uint8_t *trie, const uint8_t *limit, const char *name) {
    const uint8_t *node = trie;

    while (node && node < limit) {
        uintptr_t size = read_uleb(&node, limit);

        if (name[0] == '\0' && size != 0) {

            return node;
        }

        const uint8_t *edge = node + size;
        uint8_t count = edge < limit ? *edge++ : 0;

        node = NULL;

        for (uint8_t i = 0; i < count && !node; i++) {
            const char *text = (const char *)edge;
            size_t length = strlen(text);

            edge += length + 1;

            uintptr_t offset = read_uleb(&edge, limit);

            if (strncmp(text, name, length) == 0) {
                name += length;
                node = trie + offset;
            }
        }
    }

    return NULL;
}

static MSImageRef linked_image(const image_header_t *mh, uintptr_t ordinal) {
    const struct load_command *lc = (const struct load_command *)(mh + 1);

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        bool is_library = lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB || lc->cmd == LC_REEXPORT_DYLIB || lc->cmd == LC_LOAD_UPWARD_DYLIB;

        if (is_library && --ordinal == 0) {

            return MSGetImageByName((const char *)lc + ((const struct dylib_command *)lc)->dylib.name.offset);
        }

        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }

    return NULL;
}

static void *find_exported(const image_header_t *mh, const char *name) {
    struct image_layout layout;

    if (mh->magic != IMAGE_MAGIC) {

        return NULL;
    }

    read_layout(mh, &layout);

    const uint8_t *trie = layout.linkedit + layout.exports;
    const uint8_t *limit = trie + layout.exports_size;
    const uint8_t *p = layout.linkedit ? find_export(trie, limit, name) : NULL;

    if (!p) {

        return NULL;
    }

    uintptr_t flags = read_uleb(&p, limit);
    uintptr_t value = read_uleb(&p, limit);

    if (flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
        const image_header_t *owner = linked_image(mh, value);

        return owner ? find_exported(owner, p[0] != '\0' ? (const char *)p : name) : NULL;
    }

    if (flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) {

        return resolve((uint8_t *)mh + read_uleb(&p, limit));
    }

    return (flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE ? (void *)value : (uint8_t *)mh + value;
}

static const uint8_t *find_resolver(const uint8_t *trie, const uint8_t *limit, const uint8_t *node, uintptr_t stub) {
    uintptr_t size = read_uleb(&node, limit);
    const uint8_t *edge = node + size;

    if (size != 0 && (read_uleb(&node, limit) & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) && read_uleb(&node, limit) == stub) {

        return node;
    }

    uint8_t count = edge < limit ? *edge++ : 0;
    const uint8_t *found = NULL;

    for (uint8_t i = 0; i < count && !found; i++) {
        edge += strlen((const char *)edge) + 1;
        found = find_resolver(trie, limit, trie + read_uleb(&edge, limit), stub);
    }

    return found;
}

void *find_implementation(const image_header_t *mh, uintptr_t stub) {
    struct image_layout layout;

    read_layout(mh, &layout);

    const uint8_t *trie = layout.linkedit + layout.exports;
    const uint8_t *limit = trie + layout.exports_size;
    const uint8_t *p = layout.linkedit ? find_resolver(trie, limit, trie, stub - (uintptr_t)mh) : NULL;

    return p ? resolve((uint8_t *)mh + read_uleb(&p, limit)) : NULL;
}

static void *find_in_table(const image_header_t *mh, const char *name) {
    struct image_layout layout;

    if (mh->magic != IMAGE_MAGIC) {

        return NULL;
    }

    read_layout(mh, &layout);

    const struct symtab_command *symtab = layout.symtab;

    if (!symtab || !layout.linkedit) {

        return NULL;
    }

    const image_nlist_t *syms = (const image_nlist_t *)(layout.linkedit + symtab->symoff);
    const char *strs = (const char *)(layout.linkedit + symtab->stroff);
    void *local = NULL;

    for (uint32_t i = 0; i < symtab->nsyms; i++) {
        uint32_t strx = syms[i].n_un.n_strx;
        uint8_t type = syms[i].n_type & N_TYPE;

        if ((syms[i].n_type & N_STAB) || (type != N_SECT && type != N_ABS) || strx == 0 || strx >= symtab->strsize || strcmp(strs + strx, name) != 0) {
            continue;
        }

        void *address = (void *)((uintptr_t)syms[i].n_value + (type == N_SECT ? layout.slide : 0));

        if (type == N_SECT && (syms[i].n_desc & N_SYMBOL_RESOLVER)) {
            address = resolve(address);
        }

        if (syms[i].n_type & N_EXT) {

            return address;
        }

        if (!local) {
            local = address;
        }
    }

    return local;
}

static void *find_everywhere(const char *name) {
    void *found = name[0] == '_' ? plain_address(dlsym(RTLD_DEFAULT, name + 1)) : NULL;
    const image_header_t *owner = found ? image_of((uintptr_t)found) : NULL;
    uint32_t count = _dyld_image_count();

    for (uint32_t i = 0; i < count; i++) {
        const image_header_t *mh = (const image_header_t *)_dyld_get_image_header(i);
        void *exact = mh ? (found ? find_exported(mh, name) : find_in_table(mh, name)) : NULL;

        if (exact && (!found || image_of((uintptr_t)exact) == owner)) {

            return exact;
        }
    }

    return found;
}

EXPORT void *MSFindSymbol(MSImageRef image, const char *name) {
    if (!name) {

        return NULL;
    }

    if (!image) {

        return find_everywhere(name);
    }

    void *exported = find_exported(image, name);

    return exported ? exported : find_in_table(image, name);
}

static bool find_section(const image_header_t *mh, uintptr_t slide, uintptr_t target, struct function *section) {
    const struct load_command *lc = (const struct load_command *)(mh + 1);

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const image_segment_t *seg = (const image_segment_t *)lc;
        const image_section_t *sections = (const image_section_t *)(seg + 1);
        uint32_t count = lc->cmd == IMAGE_LC_SEGMENT ? seg->nsects : 0;

        for (uint32_t j = 0; j < count; j++) {
            uintptr_t start = slide + (uintptr_t)sections[j].addr;

            if (target >= start && target - start < (uintptr_t)sections[j].size) {
                section->start = start;
                section->end = start + (uintptr_t)sections[j].size;
                section->is_stub = (sections[j].flags & SECTION_TYPE) == S_SYMBOL_STUBS;

                return true;
            }
        }

        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }

    return false;
}

static bool narrow(struct function *function, uintptr_t start, uintptr_t target) {
    if (start > target) {
        function->end = start < function->end ? start : function->end;

        return false;
    }

    function->start = start > function->start ? start : function->start;

    return true;
}

static void narrow_by_starts(const struct image_layout *layout, uintptr_t base, uintptr_t target, struct function *function) {
    const uint8_t *p = layout->linkedit + layout->starts->dataoff;
    const uint8_t *limit = p + layout->starts->datasize;
    uintptr_t start = base;
    uintptr_t delta = 0;

    do {
        delta = read_uleb(&p, limit);
        start += delta;
    } while (delta != 0 && narrow(function, start, target));
}

static void narrow_by_unwind_page(const uint8_t *page, uintptr_t base, uintptr_t first, uintptr_t target, struct function *function) {
    const struct unwind_info_regular_second_level_page_header *header = (const void *)page;
    const struct unwind_info_regular_second_level_entry *regular = (const void *)(page + header->entryPageOffset);
    const uint32_t *compressed = (const void *)(page + header->entryPageOffset);
    bool is_regular = header->kind == UNWIND_SECOND_LEVEL_REGULAR;
    bool more = true;

    for (uint32_t i = 0; i < header->entryCount && more; i++) {
        uintptr_t start = is_regular ? base + regular[i].functionOffset : first + UNWIND_INFO_COMPRESSED_ENTRY_FUNC_OFFSET(compressed[i]);

        more = narrow(function, start, target);
    }
}

static void narrow_by_unwind(const struct image_layout *layout, uintptr_t base, uintptr_t target, struct function *function) {
    const struct unwind_info_section_header *header = (const void *)layout->unwind;
    const struct unwind_info_section_header_index_entry *index = (const void *)(layout->unwind + header->indexSectionOffset);
    const struct unwind_info_section_header_index_entry *last = NULL;

    for (uint32_t i = 0; i < header->indexCount && narrow(function, base + index[i].functionOffset, target); i++) {
        last = &index[i];
    }

    if (last && last->secondLevelPagesSectionOffset != 0) {
        narrow_by_unwind_page(layout->unwind + last->secondLevelPagesSectionOffset, base, base + last->functionOffset, target, function);
    }
}

const image_header_t *image_of(uintptr_t target) {
    Dl_info info;

    return dladdr((void *)target, &info) ? (const image_header_t *)info.dli_fbase : NULL;
}

struct function find_function(uintptr_t target) {
    vm_prot_t prot = VM_PROT_NONE;
    struct function function = { .image = image_of(target), .start = target, .end = target, .exact = false, .is_stub = false };
    struct function section = function;
    struct image_layout layout;

    if (function.image) {
        read_layout(function.image, &layout);
    }

    if (!function.image || !find_section(function.image, layout.slide, target, &section)) {
        function.end += protection_span((const void *)target, LONGEST_FUNCTION, &prot);

        return function;
    }

    if (layout.linkedit && layout.starts && layout.starts->datasize != 0) {
        section.exact = true;
        narrow_by_starts(&layout, (uintptr_t)function.image, target, &section);
    } else if (layout.unwind) {
        section.exact = true;
        narrow_by_unwind(&layout, (uintptr_t)function.image, target, &section);
    } else {
        section.start = target;
        section.end = section.end - target > LONGEST_FUNCTION ? target + LONGEST_FUNCTION : section.end;
    }

    return section;
}
