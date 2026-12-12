#pragma once

// sr_user_data: the CLI verbs of this plugin. The wire codec is in sr_user_data.h.

namespace silkroad::smc::sr_user_data {

// CLI verbs: history, detail, nick, char, item, guild, char-item, siege, refresh (all reads).
void RegisterSrUserDataVerbs();

} // namespace silkroad::smc::sr_user_data
