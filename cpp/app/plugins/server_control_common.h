#pragma once

// server_control: what the one-shot verbs and the long-running monitor share. The wire codec is in server_control.h.

#include "silkroad/smc/link.h"
#include "silkroad/smc/plugins/server_control.h"

#include <string>
#include <vector>

namespace silkroad::smc::server_control {

// A process of the 0xB002 server list as the console's node record (kind by program name, certifier, machine).
SmcNode ToNode(const ServerProcess &p);

// "server is not offline : ^3%d:^4%s" -> "server is not offline : 12:SR_ShardManager" (the colour codes are dropped).
std::string RefusalMessage(SmcRefusal r, const ServerProcess &p);

}  // namespace silkroad::smc::server_control
