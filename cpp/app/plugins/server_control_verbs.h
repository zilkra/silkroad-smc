#pragma once

// server_control: the CLI verbs of this plugin. The wire codec is in server_control.h.

namespace silkroad::smc::server_control {

// Registered from cpp/app/main.cpp before RunCli. Read verbs: `faculty`, `perf`, `shard-services`, `topology`,
// `suspect-show`. Write verbs (--yes): `launch`, `shutdown`, `kill`, `start-service`, `stop-service`, `rename-shard`,
// `set-max-user`, `set-service-type`, `refresh-article`, `refresh-franchise-ip`, `suspect-register`,
// `suspect-unregister`. `monitor` (write, --yes) stays connected and runs the plugin's timers and command locks; commands
// are typed on stdin (server_control_monitor.h).
void RegisterServerControlVerbs();

} // namespace silkroad::smc::server_control
