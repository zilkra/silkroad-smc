#pragma once

// user_control: the CLI verbs of this plugin. The wire codec is in user_control.h.

namespace silkroad::smc::user_control {

// Registered from cpp/app/main.cpp before RunCli: `user-control query <text|*>` (0x7200), `user-control ban
// <account> --yes` (0x7201, a write) and `user-control watch <seconds>`, which listens for the two answers.
void RegisterUserControlVerbs();

} // namespace silkroad::smc::user_control
