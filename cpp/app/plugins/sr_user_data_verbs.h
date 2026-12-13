#pragma once

// sr_user_data: the CLI verbs of this plugin. The wire codec is in sr_user_data.h.

namespace silkroad::smc::sr_user_data {

// CLI verbs: history, detail, nick, char, guild, guild-storage, char-item, siege, refresh. All are reads; none takes an opcode.
void RegisterSrUserDataVerbs();

} // namespace silkroad::smc::sr_user_data
