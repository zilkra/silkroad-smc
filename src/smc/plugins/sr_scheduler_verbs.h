#pragma once

// sr_scheduler: the CLI verbs of this plugin. The wire codec is in sr_scheduler.h.

namespace smc::sr_scheduler {

// Registers the "sr-scheduler" CLI verbs (src/smc/cli.h).
void RegisterSrSchedulerVerbs();

} // namespace smc::sr_scheduler
