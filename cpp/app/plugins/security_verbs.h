#pragma once

// security: the CLI verbs of this plugin. The wire codec is in security.h.

namespace silkroad::smc::security {

// Registered from cpp/app/main.cpp before RunCli: `security query` (read) and one write verb per change action
// (`add-desc`, `del-desc`, `assign-desc`, `unassign-desc`, `edit-desc`, `add-user`, `del-user`, `change-user`).
void RegisterSecurityVerbs();

} // namespace silkroad::smc::security
