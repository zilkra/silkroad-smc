#pragma once

// module_patch: the CLI verbs of this plugin. The wire codec is in module_patch.h.

namespace smc {

// Registered from src/smc/smc_main.cpp before RunCli: `module-patch versions` (read) and
// `module-patch upload <first-byte-module-key> <second-byte-menu-choice> <file>` (write, CAPTURE_GATED argument meanings).
void RegisterModulePatchVerbs();

} // namespace smc
