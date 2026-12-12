#pragma once

// notice: the CLI verbs of this plugin. The wire codec is in notice.h.

namespace silkroad::smc::notice {

// CLI verbs: "list" (read), "add" / "edit" / "delete" (writes).
void RegisterNoticeVerbs();

} // namespace silkroad::smc::notice
