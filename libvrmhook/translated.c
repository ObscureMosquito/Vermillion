//
//  translated.c
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#if defined(__x86_64__)

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <mach/mach.h>

#include "translated.h"
#include "hook.h"
#include "hook_x86.h"
#include "image.h"
#include "patch.h"
#include "relay.h"
#include "platform/x86_64/x86asm/x86asm.h"

#define JUMP_OPCODE 0xE9
#define JUMP_ADDRESS_OFFSET 6
#define LOWEST_LANDING 0x100000000ull
#define MAX_PUSHED 120

struct entry_setup {
    size_t length;
    uint32_t pushed;
    uint32_t frame;
    bool framed;
};

struct byte_hook {
    uint8_t *target;
    uint8_t *place;
    struct entry_setup setup;
    uint8_t *address;
    uint8_t jump[X86_JUMP_LEN];
    struct byte_hook *next;
};

struct landing_page {
    uint64_t address;
    struct landing_page *next;
};

static struct byte_hook *byte_hooks = NULL;
static struct landing_page *landing_pages = NULL;

static bool own_landing_page(uint64_t address) {
    struct landing_page *page = landing_pages;

    while (page && page->address != address) {
        page = page->next;
    }

    if (page) {

        return true;
    }

    page = calloc(1, sizeof(*page));

    if (!page || !claim_page(address)) {
        free(page);

        return false;
    }

    page->address = address;
    page->next = landing_pages;
    landing_pages = page;

    return true;
}

static uint8_t *find_landing(const struct byte_hook *hook, const struct function *function) {
    static const uint8_t unused[X86_JUMP_LEN];
    uint64_t place = (uint64_t)hook->place;
    vm_prot_t prot = VM_PROT_NONE;
    int32_t distance = 0;

    if (*hook->place == JUMP_OPCODE || protection_span(hook->place, X86_JUMP_LEN, &prot) < X86_JUMP_LEN || place + X86_JUMP_LEN > function->end) {

        return NULL;
    }

    memcpy(&distance, hook->place + 1, sizeof(distance));

    uint64_t landing = place + X86_JUMP_LEN + (uint64_t)(int64_t)distance;
    uint64_t page = landing & ~(uint64_t)(vm_page_size - 1);

    if (landing < LOWEST_LANDING || landing + X86_JUMP_LEN > page + vm_page_size || !own_landing_page(page)) {

        return NULL;
    }

    return memcmp((const void *)landing, unused, sizeof(unused)) == 0 ? (uint8_t *)landing : NULL;
}

static bool skip_setup(const uint8_t *target, struct entry_setup *setup) {
    static const uint8_t set_frame[] = { 0x48, 0x89, 0xE5 };
    const uint8_t *code = target + setup->length;
    size_t prefix = code[0] == 0x41 ? 1 : 0;

    if ((code[prefix] & 0xF8) == 0x50 && setup->pushed < MAX_PUSHED) {
        setup->pushed += sizeof(uint64_t);
        setup->length += prefix + 1;

        if (code[0] == 0x55 && !setup->framed) {
            setup->frame = setup->pushed;
        }

        return true;
    }

    if (memcmp(code, set_frame, sizeof(set_frame)) != 0 || setup->frame == 0 || setup->framed) {

        return false;
    }

    setup->framed = true;
    setup->length += sizeof(set_frame);

    return true;
}

static void undo_setup(struct x86builder *b, const struct entry_setup *setup) {
    uint8_t load_frame[] = { 0x48, 0x8B, 0x6C, 0x24, (uint8_t)(setup->pushed - setup->frame) };
    uint8_t drop_pushed[] = { 0x48, 0x8D, 0x64, 0x24, (uint8_t)setup->pushed };

    if (setup->framed) {
        x86_emit(b, load_frame, sizeof(load_frame));
    }

    if (setup->pushed != 0) {
        x86_emit(b, drop_pushed, sizeof(drop_pushed));
    }
}

static uint8_t *write_relay(struct byte_hook *hook, size_t stolen, uint64_t from, void *replace, uint8_t **original) {
    uint64_t base = (uint64_t)hook->target;
    struct reach reach = reach_of(hook->target, stolen, from);
    uint8_t *relay = relay_reserve(&reach);

    if (!relay) {

        return NULL;
    }

    static const uint8_t nop = 0x90;
    uint8_t code[RELAY_BYTES];
    struct x86builder b = { .out = code, .cap = sizeof(code), .n = 0, .ok = TRUE };

    undo_setup(&b, &hook->setup);

    while ((b.n + JUMP_ADDRESS_OFFSET) % sizeof(uint64_t) != 0) {
        x86_emit(&b, &nop, sizeof(nop));
    }

    hook->address = relay + b.n + JUMP_ADDRESS_OFFSET;
    x86_jmp_abs(&b, (uint64_t)replace);
    *original = relay + b.n;

    if (!x86_relocate(&b, hook->target, stolen, base, (uint64_t)relay, TRUE)) {

        return NULL;
    }

    x86_jmp_abs(&b, base + stolen);

    return b.ok && relay_write(relay, code, b.n) ? relay : NULL;
}

static bool install_hook(struct byte_hook *hook, const struct function *function, size_t stolen, uint8_t *landing, void *replace, void **result) {
    uint8_t jump[X86_JUMP_LEN];
    uint8_t *original = NULL;
    uint8_t *from = landing ? landing : hook->place;
    uint8_t *relay = write_relay(hook, stolen, (uint64_t)from, replace, &original);

    if (!relay || x86_encode_jump(jump, (uint64_t)from, (uint64_t)relay) == 0) {

        return false;
    }

    if (landing && !relay_write(landing, jump, sizeof(jump))) {

        return false;
    }

    return install_patch(function, hook->place, jump, landing ? 1 : sizeof(jump), true, original, result);
}

static bool hook_place(struct byte_hook *hook, void *replace, const struct function *function, void **result) {
    hook->place = hook->target + hook->setup.length;

    vm_prot_t prot = VM_PROT_NONE;
    size_t avail = protection_span(hook->place, X86_MAX_INSN_LEN, &prot);
    size_t length = x86_displaceable(hook->place, avail, 1, (uint64_t)hook->place, TRUE);

    if (length == 0 || !can_overwrite(function, (uintptr_t)hook->target, hook->setup.length + 1)) {

        return false;
    }

    size_t stolen = hook->setup.length + length;
    uint8_t *landing = find_landing(hook, function);

    if (landing && install_hook(hook, function, stolen, landing, replace, result)) {

        return true;
    }

    return length >= X86_JUMP_LEN && install_hook(hook, function, stolen, NULL, replace, result);
}

static bool add_byte_hook(uint8_t *target, void *replace, const struct function *function, void **result) {
    struct byte_hook *hook = calloc(1, sizeof(*hook));

    if (!hook) {

        return false;
    }

    hook->target = target;

    do {
        if (hook_place(hook, replace, function, result)) {
            memcpy(hook->jump, hook->place, sizeof(hook->jump));
            hook->next = byte_hooks;
            byte_hooks = hook;

            return true;
        }
    } while (skip_setup(target, &hook->setup));

    free(hook);

    return false;
}

static void change_byte_hook(const struct byte_hook *hook, void *replace, void **result) {
    void *original = NULL;

    memcpy(&original, hook->address, sizeof(original));

    if (result) {
        *result = original;
    }

    if (!relay_write(hook->address, &replace, sizeof(replace)) && result) {
        *result = NULL;
    }
}

bool hook_translated(uint8_t *target, void *replace, const struct function *function, void **result) {
    const struct byte_hook *hook = byte_hooks;

    while (hook && (hook->target != target || memcmp(hook->place, hook->jump, sizeof(hook->jump)) != 0)) {
        hook = hook->next;
    }

    if (!hook) {

        return add_byte_hook(target, replace, function, result);
    }

    change_byte_hook(hook, replace, result);

    return true;
}

#endif
