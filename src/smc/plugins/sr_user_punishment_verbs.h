#pragma once

// sr_user_punishment: the CLI verbs of this plugin. The wire codec is in sr_user_punishment.h.

namespace smc::sr_user_punishment {

// Registered from src/smc/smc_main.cpp: "list" (read), "punishments" (read), "register" and "update"
// (write).
void RegisterSrUserPunishmentVerbs();

} // namespace smc::sr_user_punishment
