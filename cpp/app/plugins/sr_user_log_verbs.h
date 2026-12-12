#pragma once

// sr_user_log: the CLI verbs of this plugin. The wire codec is in sr_user_log.h.

namespace silkroad::smc::sr_user_log {

// Registered from cpp/app/main.cpp: "cash", "game", "event", "siege", "smlog" (all read verbs).
void RegisterSrUserLogVerbs();

} // namespace silkroad::smc::sr_user_log
