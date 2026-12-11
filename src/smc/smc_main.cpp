// SmcConsole.exe: command-line front end of our own service-manager console. See smc/cli.h.
#include "smc/cli.h"
#include "smc/plugins/concurrent_user_log.h"
#include "smc/plugins/concurrent_user_log_verbs.h"
#include "smc/plugins/notice.h"
#include "smc/plugins/notice_verbs.h"
#include "smc/plugins/sr_notice.h"
#include "smc/plugins/sr_notice_verbs.h"
#include "smc/plugins/module_patch.h"
#include "smc/plugins/module_patch_verbs.h"
#include "smc/plugins/cas.h"
#include "smc/plugins/cas_verbs.h"
#include "smc/plugins/sr_scheduler.h"
#include "smc/plugins/sr_scheduler_verbs.h"
#include "smc/plugins/sr_statistics.h"
#include "smc/plugins/sr_statistics_verbs.h"
#include "smc/plugins/security.h"
#include "smc/plugins/security_verbs.h"
#include "smc/plugins/sr_user_log.h"
#include "smc/plugins/sr_user_log_verbs.h"
#include "smc/plugins/sr_user_punishment.h"
#include "smc/plugins/sr_user_punishment_verbs.h"
#include "smc/plugins/user_control.h"
#include "smc/plugins/user_control_verbs.h"
#include "smc/plugins/sr_user_data.h"
#include "smc/plugins/sr_user_data_verbs.h"
#include "smc/plugins/sr_user_edit.h"
#include "smc/plugins/sr_user_edit_verbs.h"
#include "smc/plugins/server_control.h"
#include "smc/plugins/server_control_verbs.h"

#include <iostream>

int main(int argc, char **argv) {
    smc::concurrent_user_log::RegisterConcurrentUserLogVerbs();
    smc::notice::RegisterNoticeVerbs();
    smc::sr_notice::RegisterSrNoticeVerbs();
    smc::RegisterModulePatchVerbs();
    smc::cas::RegisterCasVerbs();
    smc::sr_scheduler::RegisterSrSchedulerVerbs();
    smc::sr_statistics::RegisterSrStatisticsVerbs();
    smc::security::RegisterSecurityVerbs();
    smc::user_control::RegisterUserControlVerbs();
    smc::sr_user_log::RegisterSrUserLogVerbs();
    smc::sr_user_punishment::RegisterSrUserPunishmentVerbs();
    smc::sr_user_data::RegisterSrUserDataVerbs();
    smc::sr_user_edit::RegisterSrUserEditVerbs();
    smc::server_control::RegisterServerControlVerbs();
    return smc::RunCli(argc, argv, std::cout);
}
