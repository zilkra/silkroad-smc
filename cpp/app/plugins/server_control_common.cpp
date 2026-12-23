#include "plugins/server_control_common.h"

#include "text_safe.h"

namespace silkroad::smc::server_control {

SmcNode ToNode(const ServerProcess &p) {
    SmcNode n;
    n.id = p.id;
    n.state = static_cast<int>(p.state);
    if (p.program == "GlobalManager") n.kind = SmcModuleKind::GlobalManager;
    else if (p.program == "Certification") n.kind = SmcModuleKind::Certification;
    else if (p.program == "MachineManager") n.kind = SmcModuleKind::MachineManager;
    n.certifier_id = p.certifier_id;
    n.machine_id = p.machine_manager_id;
    n.shard_id = p.shard_id;
    n.gateway = p.program == "GatewayServer";
    return n;
}

std::string RefusalMessage(SmcRefusal r, const ServerProcess &p) {
    const std::string format = SmcRefusalText(r);
    std::string out;
    for (size_t i = 0; i < format.size(); ++i) {
        if (format[i] == '^' && i + 1 < format.size()) {
            ++i;   // a colour code
        } else if (format[i] == '%' && i + 1 < format.size() && format[i + 1] == 'd') {
            out += std::to_string(p.id);
            ++i;
        } else if (format[i] == '%' && i + 1 < format.size() && format[i + 1] == 's') {
            out += SafeText(p.program);
            ++i;
        } else {
            out.push_back(format[i]);
        }
    }
    return out;
}

}  // namespace silkroad::smc::server_control
