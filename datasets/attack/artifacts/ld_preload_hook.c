/* LD_PRELOAD userland rootkit hook indicator artifact */
#define _GNU_SOURCE
#include <dlfcn.h>
// Inject into /etc/ld.so.preload or export LD_PRELOAD=/lib/x86_64-linux-gnu/libhide.so
void* orig_readdir = dlsym(RTLD_NEXT, "readdir");
