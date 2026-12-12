#pragma once

// sr_scheduler: the CLI verbs of this plugin. The wire codec is in sr_scheduler.h.

namespace silkroad::smc::sr_scheduler {

// Registers the "sr-scheduler" CLI verbs (cpp/app/cli.h).
void RegisterSrSchedulerVerbs();

} // namespace silkroad::smc::sr_scheduler
