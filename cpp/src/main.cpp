#include "ippeek/app/application.hpp"
#include "ippeek/config/config.hpp"
#include "ippeek/version.hpp"

#include <iostream>
#include <string>
#include <utility>
#include <vector>

int main(int argc, char** argv) {
    std::vector<std::string> args;
    if (argc > 1 && argv != nullptr) {
        args.reserve(static_cast<std::size_t>(argc - 1));
        for (int i = 1; i < argc; ++i) {
            if (argv[i] != nullptr) {
                args.emplace_back(argv[i]);
            }
        }
    }

    auto cfg_res = ippeek::config::load_config(args);
    if (!cfg_res.has_value()) {
        if (cfg_res.error().is(ippeek::core::ErrorCode::HelpRequested)) {
            std::cout << cfg_res.error().message;
            if (!cfg_res.error().message.empty() && cfg_res.error().message.back() != '\n') {
                std::cout << '\n';
            }
            return 0;
        }
        std::cerr << "[ippeek] config error: " << cfg_res.error().message << '\n';
        return 1;
    }

    if (cfg_res.value().show_version) {
        std::cout << "ippeek " << ippeek::kVersion
                  << " (tls=" << (ippeek::kTlsEnabled ? "enabled" : "disabled") << ")\n";
        return 0;
    }

    ippeek::app::Application application(std::move(cfg_res.value()), std::move(args));
    return application.run();
}
