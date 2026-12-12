#pragma once

// sr_user_edit: the CLI verbs of this plugin. The wire codec is in sr_user_edit.h.

namespace silkroad::smc::sr_user_edit {

// CLI verbs: account is a read; lookup and guild send 0x4007 (the edit family, selectors CAPTURE_GATED) so they
// are writes too, as are delete, char-edit, item-edit, item-delete, add-item,
// rename, member-nick, numeric and send change server state (Verb::writes).
void RegisterSrUserEditVerbs();

} // namespace silkroad::smc::sr_user_edit
