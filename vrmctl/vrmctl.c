//
//  vrmctl.c
//  Vermillion
//
//  Created by Requis on 18/12/26.
//

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <syslog.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <CoreFoundation/CoreFoundation.h>

#include "vrmformat.h"

#define HOME "/Library/Vermillion"
#define TWEAK_DIR HOME "/Tweaks"
#define MANIFEST HOME "/manifest"
#define RELOAD_SYSCTL "vermillion.reload"
#define FILTER_SUFFIX ".plist"

#define NO_STRING UINT32_MAX

#define QUIET_SECONDS 1
#define MAX_WATCHED (OPEN_MAX - 64)
#define ALL_READ (S_IRUSR | S_IRGRP | S_IROTH)
#define ALL_SEARCH (S_IXUSR | S_IXGRP | S_IXOTH)
#define OTHERS_WRITE (S_IWGRP | S_IWOTH)

#define MAX_STRTAB (VRM_MAX_SIZE - sizeof(struct vrm_header) - VRM_MAX_RULES * (sizeof(struct vrm_rule) + sizeof(uint32_t)))

static struct vrm_rule g_rules[VRM_MAX_RULES];
static uint32_t g_rule_count;
static uint32_t g_trefs[VRM_MAX_RULES];
static uint32_t g_tref_count;
static uint8_t g_strtab[MAX_STRTAB];
static uint32_t g_strtab_len;
static uint32_t g_errors;
static int g_watched[MAX_WATCHED];
static size_t g_watched_count;
static struct stat g_folder;

static int fail(const char *name, const char *reason) {
    syslog(LOG_ERR, "%s: %s", name, reason);

    return 0;
}

static uint32_t intern(const char *s) {
    uint16_t slen = (uint16_t)strlen(s);

    for (uint32_t off = 0; off < g_strtab_len; ) {
        uint16_t l;
        memcpy(&l, g_strtab + off, sizeof(l));

        if (l == slen && memcmp(g_strtab + off + 2, s, slen) == 0) {

            return off;
        }

        off += 2u + l + 1u;
    }

    if (g_strtab_len + 2u + slen + 1u > sizeof(g_strtab)) {

        return NO_STRING;
    }

    uint32_t at = g_strtab_len;
    memcpy(g_strtab + g_strtab_len, &slen, sizeof(slen));
    g_strtab_len += 2;
    memcpy(g_strtab + g_strtab_len, s, slen);
    g_strtab_len += slen;
    g_strtab[g_strtab_len++] = 0;

    return at;
}

static int add_rule(const char *match, uint32_t kind, uint32_t dylib_off, uint32_t flags) {
    uint32_t match_off = g_rule_count < VRM_MAX_RULES ? intern(match) : NO_STRING;

    if (match_off == NO_STRING) {

        return 0;
    }

    g_rules[g_rule_count].str_off = match_off;
    g_rules[g_rule_count].tweak_first = g_tref_count;
    g_rules[g_rule_count].tweak_count = 0;
    g_rules[g_rule_count].kind = kind;
    g_rules[g_rule_count].flags = flags;

    if (dylib_off != NO_STRING) {
        g_trefs[g_tref_count++] = dylib_off;
        g_rules[g_rule_count].tweak_count = 1;
    }

    g_rule_count++;

    return 1;
}

static int normalize(CFStringRef text, CFStringNormalizationForm form, char *out, size_t size) {
    CFMutableStringRef copy = CFStringCreateMutableCopy(NULL, 0, text);

    if (!copy) {

        return 0;
    }

    CFStringNormalize(copy, form);
    int ok = CFStringGetCString(copy, out, (CFIndex)size, kCFStringEncodingUTF8);
    CFRelease(copy);

    return ok;
}

static int add_entry(CFStringRef entry, int is_exec, uint32_t dylib_off, uint32_t flags) {
    static const CFStringNormalizationForm forms[] = { kCFStringNormalizationFormC, kCFStringNormalizationFormD };
    char name[PATH_MAX], variant[PATH_MAX];

    if (CFGetTypeID(entry) != CFStringGetTypeID() || !CFStringGetCString(entry, name, sizeof(name), kCFStringEncodingUTF8) || name[0] == '\0') {

        return 0;
    }

    int slash = strchr(name, '/') != NULL;
    uint32_t kind = is_exec ? (slash ? VRM_MATCH_EXEC_PATH : VRM_MATCH_EXEC_NAME) : (slash ? VRM_MATCH_DYLIB_PATH : VRM_MATCH_DYLIB_NAME);
    int ok = add_rule(name, kind, dylib_off, flags);

    for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
        if (normalize(entry, forms[i], variant, sizeof(variant)) && strcmp(variant, name) != 0) {
            ok = add_rule(variant, kind, dylib_off, flags) && ok;
        }
    }

    return ok;
}

static int process_array(const char *name, CFDictionaryRef filter, CFStringRef key, int is_exec, uint32_t dylib_off, uint32_t flags) {
    CFArrayRef arr = (CFArrayRef)CFDictionaryGetValue(filter, key);

    if (!arr) {

        return 1;
    }

    if (CFGetTypeID(arr) != CFArrayGetTypeID()) {

        return fail(name, is_exec ? "Executables is not a list" : "Frameworks is not a list");
    }

    int ok = 1;

    for (CFIndex i = 0, n = CFArrayGetCount(arr); i < n; i++) {
        ok = add_entry((CFStringRef)CFArrayGetValueAtIndex(arr, i), is_exec, dylib_off, flags) && ok;
    }

    return ok || fail(name, is_exec ? "not every entry of Executables could be added" : "not every entry of Frameworks could be added");
}

static uint8_t *read_file(const char *path, uint32_t *len) {
    FILE *f = fopen(path, "rb");

    if (!f) {

        return NULL;
    }

    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (sz < 0 || sz > UINT32_MAX) {
        fclose(f);

        return NULL;
    }

    uint8_t *b = malloc((size_t)(sz > 0 ? sz : 1));

    if (!b) {
        fclose(f);

        return NULL;
    }

    if (sz > 0 && fread(b, 1, (size_t)sz, f) != (size_t)sz) {
        free(b);
        fclose(f);

        return NULL;
    }

    fclose(f);
    *len = (uint32_t)sz;

    return b;
}

static int fail_parse(const char *name, CFErrorRef error) {
    CFDictionaryRef info = CFErrorCopyUserInfo(error);
    CFStringRef detail = (CFStringRef)CFDictionaryGetValue(info, CFSTR("NSDebugDescription"));
    char text[256], reason[300];

    if (detail && CFGetTypeID(detail) == CFStringGetTypeID() && CFStringGetCString(detail, text, sizeof(text), kCFStringEncodingUTF8)) {
        snprintf(reason, sizeof(reason), "not a valid property list. %s", text);
    } else {
        snprintf(reason, sizeof(reason), "not a valid property list");
    }

    CFRelease(info);

    return fail(name, reason);
}

static int process_tweak(const char *name, const char *plist_path, const char *dylib_path) {
    uint32_t len = 0;
    uint8_t *buf = read_file(plist_path, &len);

    if (!buf) {

        return fail(name, "could not be read");
    }

    CFErrorRef error = NULL;
    CFDataRef data = CFDataCreateWithBytesNoCopy(NULL, buf, (CFIndex)len, kCFAllocatorNull);
    CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, &error);
    CFRelease(data);
    free(buf);

    if (!plist) {
        (void)fail_parse(name, error);
        CFRelease(error);

        return 0;
    }

    int ok;
    CFDictionaryRef filter = NULL;
    uint32_t flags = 0;

    if (CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
        CFTypeRef unsandbox = CFDictionaryGetValue((CFDictionaryRef)plist, CFSTR("Unsandbox"));
        flags = (unsandbox && CFEqual(unsandbox, kCFBooleanTrue)) ? VRM_RULE_UNSANDBOX : 0;
        filter = (CFDictionaryRef)CFDictionaryGetValue((CFDictionaryRef)plist, CFSTR("Filter"));
    }

    if (filter && CFGetTypeID(filter) == CFDictionaryGetTypeID()) {
        uint32_t dylib_off = dylib_path ? intern(dylib_path) : NO_STRING;

        ok = !dylib_path || dylib_off != NO_STRING || fail(name, "too many tweaks, no room for this one");

        if (dylib_off != NO_STRING || flags) {
            ok = process_array(name, filter, CFSTR("Executables"), 1, dylib_off, flags) && ok;
            ok = process_array(name, filter, CFSTR("Frameworks"), 0, dylib_off, flags) && ok;
        }
    } else {
        ok = fail(name, "no Filter dictionary");
    }

    CFRelease(plist);

    return ok;
}

static int is_filter(const char *name) {
    size_t len = strlen(name), want = strlen(FILTER_SUFFIX);

    return name[0] != '.' && len > want && strcmp(name + len - want, FILTER_SUFFIX) == 0;
}

static int build(void) {
    g_rule_count = 0;
    g_tref_count = 0;
    g_strtab_len = 0;
    g_errors = 0;

    DIR *d = opendir(TWEAK_DIR);

    if (!d) {

        return errno == ENOENT;
    }

    char real_dir[PATH_MAX];

    if (!realpath(TWEAK_DIR, real_dir)) {
        closedir(d);

        return 0;
    }

    struct dirent *e;

    while ((e = readdir(d)) != NULL) {
        if (!is_filter(e->d_name)) {
            continue;
        }

        int base = (int)(strlen(e->d_name) - strlen(FILTER_SUFFIX));
        struct stat dylib;
        char dylib_path[PATH_MAX], plist_path[PATH_MAX];
        snprintf(dylib_path, sizeof(dylib_path), "%s/%.*s.dylib", real_dir, base, e->d_name);
        snprintf(plist_path, sizeof(plist_path), "%s/%s", TWEAK_DIR, e->d_name);

        uint32_t rules = g_rule_count;
        int has_dylib = lstat(dylib_path, &dylib) == 0;

        if (!process_tweak(e->d_name, plist_path, has_dylib ? dylib_path : NULL)) {
            g_errors++;
        } else if (g_rule_count == rules) {
            (void)fail(e->d_name, has_dylib ? "no Executables or Frameworks in Filter" : "the dylib with the same name is missing");
        }
    }

    closedir(d);

    return 1;
}

static uint8_t *serialize(uint32_t *out_len) {
    uint32_t rules_sz = g_rule_count * (uint32_t)sizeof(struct vrm_rule);
    uint32_t trefs_sz = g_tref_count * (uint32_t)sizeof(uint32_t);
    uint32_t total = (uint32_t)sizeof(struct vrm_header) + rules_sz + trefs_sz + g_strtab_len;

    uint8_t *buf = malloc(total);

    if (!buf) {

        return NULL;
    }

    struct vrm_header *h = (struct vrm_header *)buf;
    memcpy(h->magic, VRM_MAGIC, sizeof(h->magic));
    h->rule_count = g_rule_count;
    h->tweak_ref_count = g_tref_count;
    h->strtab_len = g_strtab_len;

    uint32_t off = (uint32_t)sizeof(struct vrm_header);
    memcpy(buf + off, g_rules, rules_sz);
    off += rules_sz;
    memcpy(buf + off, g_trefs, trefs_sz);
    off += trefs_sz;
    memcpy(buf + off, g_strtab, g_strtab_len);

    *out_len = total;

    return buf;
}

static int write_file(const char *path, const uint8_t *buf, uint32_t len) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);

    int fd = mkstemp(tmp);

    if (fd < 0) {

        return 0;
    }

    int ok = write(fd, buf, len) == (ssize_t)len && fchmod(fd, 0644) == 0 && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;

    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);

        return 0;
    }

    return 1;
}

static int same_contents(const char *path, const uint8_t *buf, uint32_t len) {
    uint32_t have_len = 0;
    uint8_t *have = read_file(path, &have_len);
    int same = (have && have_len == len && memcmp(have, buf, len) == 0);
    free(have);

    return same;
}

static int reload(void) {
    int one = 1;

    if (sysctlbyname(RELOAD_SYSCTL, NULL, NULL, &one, sizeof(one)) == 0) {

        return 1;
    }

    int not_loaded = errno == ENOENT;
    syslog(LOG_ERR, "%s", not_loaded ? "the kext is not loaded" : "the kext could not load the manifest");

    return not_loaded;
}

static int compare_cmd(void) {
    if (!build()) {
        printf("could not read %s\n", TWEAK_DIR);

        return 1;
    }

    uint32_t nl = 0;
    uint8_t *nb = serialize(&nl);

    int had = (access(MANIFEST, F_OK) == 0);
    int synced = (nb && same_contents(MANIFEST, nb, nl));

    free(nb);

    if (g_errors) {
        printf("out of sync: %u tweak filter(s) with errors\n", g_errors);

        return 1;
    }

    if (!had) {
        printf("out of sync: no manifest on disk\n");

        return 1;
    }

    if (synced) {
        printf("in sync (%u rules)\n", g_rule_count);

        return 0;
    }

    printf("out of sync: manifest stale\n");

    return 1;
}

static void protect(const char *path, mode_t type, mode_t needed) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat info;

    if (fd < 0) {

        return;
    }

    if (fstat(fd, &info) == 0 && (info.st_mode & S_IFMT) == type) {
        mode_t mode = (info.st_mode & ACCESSPERMS & ~OTHERS_WRITE) | needed;

        if ((info.st_uid != 0 || mode != (info.st_mode & ACCESSPERMS)) && fchown(fd, 0, 0) == 0) {
            (void)fchmod(fd, mode);
        }
    }

    close(fd);
}

static void protect_tweaks(void) {
    struct stat folder;
    DIR *d = lstat(TWEAK_DIR, &folder) == 0 && S_ISDIR(folder.st_mode) ? opendir(TWEAK_DIR) : NULL;
    struct dirent *e;

    if (!d) {

        return;
    }

    protect(TWEAK_DIR, S_IFDIR, ALL_READ | ALL_SEARCH);

    while ((e = readdir(d)) != NULL) {
        char path[PATH_MAX];

        snprintf(path, sizeof(path), "%s/%s", TWEAK_DIR, e->d_name);
        protect(path, S_IFREG, ALL_READ);
    }

    closedir(d);
}

static int update_cmd(void) {
    protect_tweaks();

    if (!build()) {
        syslog(LOG_ERR, "could not read %s", TWEAK_DIR);

        return 1;
    }

    uint32_t nl = 0;
    uint8_t *nb = serialize(&nl);

    if (!nb) {
        syslog(LOG_ERR, "out of memory");

        return 1;
    }

    int written = same_contents(MANIFEST, nb, nl) || write_file(MANIFEST, nb, nl);
    int loaded = written && reload();
    free(nb);

    if (!written) {
        syslog(LOG_ERR, "could not write %s", MANIFEST);
    }

    syslog(LOG_NOTICE, "%u rules, %u errors", g_rule_count, g_errors);

    return loaded && !g_errors ? 0 : 1;
}

static void allow_many_files(void) {
    struct rlimit limit;

    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {

        return;
    }

    limit.rlim_cur = limit.rlim_max < OPEN_MAX ? limit.rlim_max : OPEN_MAX;
    (void)setrlimit(RLIMIT_NOFILE, &limit);
}

static int watch_path(int queue, const char *path) {
    int fd = g_watched_count < MAX_WATCHED ? open(path, O_EVTONLY | O_CLOEXEC) : -1;

    if (fd < 0) {

        return 0;
    }

    struct kevent change;

    EV_SET(&change, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_RENAME | NOTE_REVOKE, 0, NULL);

    if (kevent(queue, &change, 1, NULL, 0, NULL) != 0) {
        close(fd);

        return 0;
    }

    g_watched[g_watched_count++] = fd;

    return 1;
}

static struct stat current_folder(void) {
    struct stat folder;

    if (stat(TWEAK_DIR, &folder) != 0) {
        memset(&folder, 0, sizeof(folder));
    }

    return folder;
}

static int is_other_folder(void) {
    struct stat folder = current_folder();

    return folder.st_dev != g_folder.st_dev || folder.st_ino != g_folder.st_ino;
}

static int watch_tweaks(int queue) {
    while (g_watched_count > 0) {
        close(g_watched[--g_watched_count]);
    }

    int home = watch_path(queue, HOME);

    g_folder = current_folder();

    DIR *d = watch_path(queue, TWEAK_DIR) ? opendir(TWEAK_DIR) : NULL;

    if (!d) {

        return home;
    }

    struct dirent *e;

    while ((e = readdir(d)) != NULL) {
        if (is_filter(e->d_name)) {
            char path[PATH_MAX];

            snprintf(path, sizeof(path), "%s/%s", TWEAK_DIR, e->d_name);
            (void)watch_path(queue, path);
        }
    }

    closedir(d);

    return 1;
}

static int wait_for_change(int queue, const struct timespec *limit) {
    struct kevent event;
    int count;

    do {
        count = kevent(queue, NULL, 0, &event, 1, limit);
    } while (count > 0 && event.ident == (uintptr_t)g_watched[0] && !is_other_folder());

    return count;
}

static int watch_cmd(void) {
    static const struct timespec quiet = { QUIET_SECONDS, 0 };
    int queue = kqueue();
    int updated = 0;

    allow_many_files();

    while (queue >= 0 && watch_tweaks(queue)) {
        if (updated && wait_for_change(queue, &quiet) > 0) {
            continue;
        }

        (void)update_cmd();
        updated = 1;

        if (wait_for_change(queue, NULL) < 0) {
            break;
        }
    }

    syslog(LOG_ERR, "could not watch %s", HOME);

    return 1;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "watch") == 0) {

        return watch_cmd();
    }

    openlog("vrmctl", LOG_PERROR, LOG_USER);

    if (argc >= 2 && strcmp(argv[1], "compare") == 0) {

        return compare_cmd();
    }

    if (argc >= 2 && strcmp(argv[1], "update") == 0) {

        return update_cmd();
    }

    printf("usage: vrmctl <command>\n  compare   check whether %s matches the compiled manifest\n  update    recompile the manifest and reload the kext\n  watch     update every time a tweak is added, changed or removed\n", TWEAK_DIR);

    return 1;
}
