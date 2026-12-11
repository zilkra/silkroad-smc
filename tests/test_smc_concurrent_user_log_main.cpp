// Runner for one plugin test file. The test file exposes run_<plugin>_tests()
// and reports through check::g_failures; this main turns that count into the
// process exit code so ctest sees a failing case.
#include <cstdio>

#include "check.h"

int run_smc_concurrent_user_log_tests();

int main() {
    run_smc_concurrent_user_log_tests();
    const int failures = check::g_failures;
    std::printf("test_smc_concurrent_user_log: %d failure(s), %d skipped\n", failures, check::g_skipped);
    return failures == 0 ? 0 : 1;
}
