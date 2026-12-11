#pragma once

// sr_statistics: the CLI verbs of this plugin. The wire codec is in sr_statistics.h.

namespace smc::sr_statistics {

// Registers the "sr-statistics" CLI verbs (src/smc/cli.h).
void RegisterSrStatisticsVerbs();

} // namespace smc::sr_statistics
