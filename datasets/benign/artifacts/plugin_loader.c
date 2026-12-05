/* Legitimate dynamic plugin loader using dlopen/dlsym */
#include <dlfcn.h>
#include <stddef.h>

typedef int (*plugin_init_fn)(void);

int load_metrics_plugin(const char *plugin_path) {
    void *handle = dlopen(plugin_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        return -1;
    }
    plugin_init_fn init = (plugin_init_fn)dlsym(handle, "plugin_init");
    return init ? init() : -2;
}
