#include "silkroad/smc/version.h"

#include <cstdio>
#include <cstring>

int main() {
    const char *v = silkroad::smc::Version();
    if (v == nullptr || std::strlen(v) == 0) {
        std::fprintf(stderr, "FAIL: silkroad::smc::Version() is empty\n");
        return 1;
    }
    std::printf("smc version %s\n", v);
    return 0;
}
