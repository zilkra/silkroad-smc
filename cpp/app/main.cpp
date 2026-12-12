// smc: the command-line service-manager console. See cli.h.
#include "cli.h"
#include "silkroad/smc/plugins/concurrent_user_log.h"
#include "plugins/concurrent_user_log_verbs.h"
#include "silkroad/smc/plugins/notice.h"
#include "plugins/notice_verbs.h"
#include "silkroad/smc/plugins/sr_notice.h"
#include "plugins/sr_notice_verbs.h"
#include "silkroad/smc/plugins/module_patch.h"
#include "plugins/module_patch_verbs.h"
#include "silkroad/smc/plugins/cas.h"
#include "plugins/cas_verbs.h"
#include "silkroad/smc/plugins/sr_scheduler.h"
#include "plugins/sr_scheduler_verbs.h"
#include "silkroad/smc/plugins/sr_statistics.h"
#include "plugins/sr_statistics_verbs.h"
#include "silkroad/smc/plugins/security.h"
#include "plugins/security_verbs.h"
#include "silkroad/smc/plugins/sr_user_log.h"
#include "plugins/sr_user_log_verbs.h"
#include "silkroad/smc/plugins/sr_user_punishment.h"
#include "plugins/sr_user_punishment_verbs.h"
#include "silkroad/smc/plugins/user_control.h"
#include "plugins/user_control_verbs.h"
#include "silkroad/smc/plugins/sr_user_data.h"
#include "plugins/sr_user_data_verbs.h"
#include "silkroad/smc/plugins/sr_user_edit.h"
#include "plugins/sr_user_edit_verbs.h"
#include "silkroad/smc/plugins/server_control.h"
#include "plugins/server_control_verbs.h"

#include "silkroad/net/net_log.h"

#include <cstdio>
#include <iostream>

namespace {

// Connection problems go to stderr, so --json output on stdout stays clean.
void PrintNetWarning(silkroad::net::NetLogLevel level, const char *message) {
    if (level >= silkroad::net::NetLogLevel::Warn) {
        std::fprintf(stderr, "%s\n", message);
    }
}

}  // namespace

int main(int argc, char **argv) {
    silkroad::net::SetNetLogSink(&PrintNetWarning);
    silkroad::smc::concurrent_user_log::RegisterConcurrentUserLogVerbs();
    silkroad::smc::notice::RegisterNoticeVerbs();
    silkroad::smc::sr_notice::RegisterSrNoticeVerbs();
    silkroad::smc::RegisterModulePatchVerbs();
    silkroad::smc::cas::RegisterCasVerbs();
    silkroad::smc::sr_scheduler::RegisterSrSchedulerVerbs();
    silkroad::smc::sr_statistics::RegisterSrStatisticsVerbs();
    silkroad::smc::security::RegisterSecurityVerbs();
    silkroad::smc::user_control::RegisterUserControlVerbs();
    silkroad::smc::sr_user_log::RegisterSrUserLogVerbs();
    silkroad::smc::sr_user_punishment::RegisterSrUserPunishmentVerbs();
    silkroad::smc::sr_user_data::RegisterSrUserDataVerbs();
    silkroad::smc::sr_user_edit::RegisterSrUserEditVerbs();
    silkroad::smc::server_control::RegisterServerControlVerbs();
    return silkroad::smc::RunCli(argc, argv, std::cout);
}
