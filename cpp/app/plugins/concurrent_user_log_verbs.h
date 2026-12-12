#pragma once

// concurrent_user_log: the CLI verbs of this plugin. The wire codec is in concurrent_user_log.h.

namespace silkroad::smc::concurrent_user_log {

// CLI verbs: "log" (read).
void RegisterConcurrentUserLogVerbs();

} // namespace silkroad::smc::concurrent_user_log
