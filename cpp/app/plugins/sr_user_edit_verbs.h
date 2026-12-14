#pragma once

// sr_user_edit: the CLI verbs of this plugin. The wire codec is in sr_user_edit.h.

namespace silkroad::smc::sr_user_edit {

// CLI verbs. No verb takes selector bytes. account, lookup, char-info, characters, guild-info, member-nick-lookup (old name:
// guild) and item-search only read (mode 0) and are not writes; delete, rename and member-nick change server state and are writes (Verb::writes, they need --yes).
void RegisterSrUserEditVerbs();

} // namespace silkroad::smc::sr_user_edit
