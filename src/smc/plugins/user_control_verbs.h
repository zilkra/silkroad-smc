#pragma once

// user_control: the CLI verbs of this plugin. The wire codec is in user_control.h.

namespace smc::user_control {

// Registered from src/smc/smc_main.cpp before RunCli: `user-control query <text|*>` (0x7200), `user-control ban
// <account> --yes` (0x7201, a write) and `user-control watch <seconds>`, which listens for the two answers.
void RegisterUserControlVerbs();

} // namespace smc::user_control
