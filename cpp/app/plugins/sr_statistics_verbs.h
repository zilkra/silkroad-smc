#pragma once

// sr_statistics: the CLI verbs of this plugin. The wire codec is in sr_statistics.h.

namespace silkroad::smc::sr_statistics {

// Registers the "sr-statistics" CLI verbs (cpp/app/cli.h).
void RegisterSrStatisticsVerbs();

} // namespace silkroad::smc::sr_statistics
