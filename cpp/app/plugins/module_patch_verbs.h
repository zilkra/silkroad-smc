#pragma once

// module_patch: the CLI verbs of this plugin. The wire codec is in module_patch.h.

namespace silkroad::smc {

// Registered from cpp/app/main.cpp before RunCli: `module-patch versions` (read) and
// `module-patch upload` (write; refused at once: the file transfer step is not known).
void RegisterModulePatchVerbs();

} // namespace silkroad::smc
