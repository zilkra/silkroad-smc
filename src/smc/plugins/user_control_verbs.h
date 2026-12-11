#pragma once

// user_control: the CLI verbs of this plugin. The wire codec is in user_control.h.

namespace smc::user_control {

// Registered from src/smc/smc_main.cpp before RunCli: `user-control watch <seconds>`, the read verb that listens for
// the two pushes and prints them (the plugin sends nothing).
void RegisterUserControlVerbs();

} // namespace smc::user_control
