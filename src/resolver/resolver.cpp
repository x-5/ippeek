#include "ippeek/resolver/resolver.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <tuple>
#include <utility>

namespace ippeek::resolver {

namespace {

constexpr char to_lower_ascii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool equals_ci(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (to_lower_ascii(a[i]) != to_lower_ascii(b[i])) {
            return false;
        }
    }
    return true;
}

// Address tier for Local mode (higher is better):
// 6 = stable public
// 5 = temporary public
// 4 = stable private / CGNAT / ULA
// 3 = temporary private / CGNAT / ULA
// 2 = loopback
// 1 = link-local unicast
// 0 = other reserved unicast (fallback)
// -1 = unusable / invalid
int score_local_addr(const net::InterfaceAddr& ia) noexcept {
    if (!ia.addr.is_valid() || ia.is_unusable_v6() ||
        ia.addr.is_unspecified() || ia.addr.is_multicast() || ia.addr.is_v4_mapped_v6()) {
        return -1;
    }

    switch (ia.addr.classify()) {
        case net::IpScope::Public:
            return ia.is_temporary() ? 5 : 6;
        case net::IpScope::Private:
        case net::IpScope::Cgnat:
            return ia.is_temporary() ? 3 : 4;
        case net::IpScope::Loopback:
            return 2;
        case net::IpScope::LinkLocal:
            return 1;
        case net::IpScope::Reserved:
            return 0;
        case net::IpScope::Invalid:
        case net::IpScope::Unspecified:
        case net::IpScope::Multicast:
            return -1;
    }
    return -1;
}

// Address tier for Auto mode (public addresses only):
// 6 = stable public, 5 = temporary public, -1 = not eligible.
int score_public_addr(const net::InterfaceAddr& ia) noexcept {
    if (!ia.addr.is_valid() || ia.is_unusable_v6() || !ia.addr.is_public()) {
        return -1;
    }
    return ia.is_temporary() ? 5 : 6;
}

struct SelectedAddr {
    bool found{false};
    int addr_tier{-1};
    bool has_default_route{false};
    bool is_physical{false};
    std::string iface_name;
    net::IpAddr addr;
};

bool is_better_candidate(int addr_tier,
                         bool has_default_route,
                         bool is_physical,
                         const std::string& iface_name,
                         const SelectedAddr& best) noexcept {
    if (!best.found) {
        return true;
    }
    if (addr_tier != best.addr_tier) {
        return addr_tier > best.addr_tier;
    }
    if (has_default_route != best.has_default_route) {
        return has_default_route;
    }
    if (is_physical != best.is_physical) {
        return is_physical;
    }
    return iface_name < best.iface_name;
}

SelectedAddr select_best_interface_ip(const std::vector<net::NetInterface>& candidates,
                                      net::IpFamily family,
                                      bool public_only,
                                      bool explicit_iface) {
    SelectedAddr best;
    for (const auto& iface : candidates) {
        if (!explicit_iface && (!iface.up || iface.loopback)) {
            continue;
        }
        const bool has_default_route =
            (family == net::IpFamily::V4) ? iface.default_route_v4 : iface.default_route_v6;
        const bool is_physical = !iface.is_virtual;

        for (const auto& ia : iface.addrs) {
            if (ia.addr.family() != family) {
                continue;
            }
            const int tier = public_only ? score_public_addr(ia) : score_local_addr(ia);
            if (tier < 0) {
                continue;
            }
            if (is_better_candidate(tier, has_default_route, is_physical, iface.name, best)) {
                best.found = true;
                best.addr_tier = tier;
                best.has_default_route = has_default_route;
                best.is_physical = is_physical;
                best.iface_name = iface.name;
                best.addr = ia.addr;
            }
        }
    }
    return best;
}

void sort_interfaces_for_display(std::vector<net::NetInterface>& ifaces) {
    std::stable_sort(ifaces.begin(), ifaces.end(), [](const net::NetInterface& a, const net::NetInterface& b) {
        const auto rank = [](const net::NetInterface& ni) {
            return std::tuple<int, int, int, const std::string&>(
                ni.up ? 0 : 1,
                (ni.default_route_v4 || ni.default_route_v6) ? 0 : 1,
                ni.is_virtual ? 1 : 0,
                ni.name);
        };
        return rank(a) < rank(b);
    });
}

InterfaceSummary to_summary(const net::NetInterface& ni) {
    InterfaceSummary s;
    s.index = ni.index;
    s.name = ni.name;
    s.up = ni.up;
    s.loopback = ni.loopback;
    s.is_virtual = ni.is_virtual;
    s.default_route_v4 = ni.default_route_v4;
    s.default_route_v6 = ni.default_route_v6;
    s.mac = ni.mac;
    s.addrs = ni.addrs;
    for (const auto& a : ni.addrs) {
        if (!a.addr.is_valid()) {
            continue;
        }
        if (a.addr.is_v4()) {
            s.ipv4.push_back(a.addr.to_string());
        } else if (a.addr.is_v6()) {
            s.ipv6.push_back(a.addr.to_string());
        }
    }
    return s;
}

}  // namespace

bool parse_source_mode(std::string_view s, SourceMode& out) noexcept {
    if (equals_ci(s, "auto")) {
        out = SourceMode::Auto;
        return true;
    }
    if (equals_ci(s, "local")) {
        out = SourceMode::Local;
        return true;
    }
    if (equals_ci(s, "external")) {
        out = SourceMode::External;
        return true;
    }
    return false;
}

Resolver::Resolver(std::shared_ptr<net::IInterfaceProvider> ifaces,
                   std::shared_ptr<probe::IExternalProber> prober,
                   std::shared_ptr<core::ThreadPool> pool)
    : ifaces_(std::move(ifaces)), prober_(std::move(prober)), pool_(std::move(pool)) {}

std::optional<net::IpAddr> Resolver::pick_outbound_local_ip(const net::NetInterface& iface,
                                                            net::IpFamily family) {
    int best_score = -1;
    std::optional<net::IpAddr> best;

    for (const auto& ia : iface.addrs) {
        if (ia.addr.family() != family || !ia.addr.is_valid() || ia.is_unusable_v6()) {
            continue;
        }
        if (ia.addr.is_unspecified() || ia.addr.is_multicast() ||
            ia.addr.is_link_local_unicast() || ia.addr.is_loopback() ||
            ia.addr.is_v4_mapped_v6()) {
            continue;
        }

        int score = -1;
        const auto scope = ia.addr.classify();
        if (scope == net::IpScope::Public) {
            score = ia.is_temporary() ? 3 : 4;
        } else if (scope == net::IpScope::Private || scope == net::IpScope::Cgnat) {
            score = ia.is_temporary() ? 1 : 2;
        }

        if (score > best_score) {
            best_score = score;
            best = ia.addr;
        }
    }

    return best;
}

core::Result<std::vector<InterfaceSummary>> Resolver::list_interfaces(bool include_loopback) const {
    if (!ifaces_) {
        return core::Result<std::vector<InterfaceSummary>>::fail(core::ErrorCode::InternalError,
                                                                 "interface provider not configured");
    }

    auto raw_res = ifaces_->list();
    if (!raw_res) {
        return core::Result<std::vector<InterfaceSummary>>::fail(raw_res.error());
    }

    std::vector<net::NetInterface> filtered;
    filtered.reserve(raw_res.value().size());
    for (auto& ni : raw_res.value()) {
        if (!include_loopback && ni.loopback) {
            continue;
        }
        filtered.push_back(std::move(ni));
    }

    sort_interfaces_for_display(filtered);

    std::vector<InterfaceSummary> out;
    out.reserve(filtered.size());
    for (const auto& ni : filtered) {
        out.push_back(to_summary(ni));
    }
    return core::Result<std::vector<InterfaceSummary>>::ok(std::move(out));
}

core::Result<ResolveOutput> Resolver::resolve(const ResolveOptions& opts, std::stop_token stop) const {
    if (opts.version != "4" && opts.version != "6" && opts.version != "all") {
        return core::Result<ResolveOutput>::fail(core::ErrorCode::InvalidArgument,
                                                 "invalid version: expected 4, 6, or all");
    }
    if (!ifaces_) {
        return core::Result<ResolveOutput>::fail(core::ErrorCode::InternalError,
                                                 "interface provider not configured");
    }

    auto all_res = ifaces_->list();
    if (!all_res) {
        return core::Result<ResolveOutput>::fail(all_res.error());
    }

    std::vector<net::NetInterface> candidates;
    const net::NetInterface* explicit_iface = nullptr;

    if (!opts.iface.empty()) {
        for (auto& ni : all_res.value()) {
            if (ni.name == opts.iface) {
                candidates.push_back(std::move(ni));
                break;
            }
        }
        if (candidates.empty()) {
            return core::Result<ResolveOutput>::fail(core::ErrorCode::InterfaceNotFound,
                                                     "network interface not found: " + opts.iface);
        }
        explicit_iface = &candidates.front();
    } else {
        candidates.reserve(all_res.value().size());
        for (auto& ni : all_res.value()) {
            if (ni.loopback) {
                continue;
            }
            candidates.push_back(std::move(ni));
        }
        sort_interfaces_for_display(candidates);
    }

    ResolveOutput out;
    out.interfaces.reserve(candidates.size());
    for (const auto& ni : candidates) {
        out.interfaces.push_back(to_summary(ni));
    }

    const bool want_v4 = (opts.version == "4" || opts.version == "all");
    const bool want_v6 = (opts.version == "6" || opts.version == "all");

    if (want_v4 && want_v6 && pool_ != nullptr) {
        struct AsyncSlot {
            std::mutex mu;
            std::condition_variable cv;
            bool done{false};
            IpResult res;
        };
        struct SlotGuard {
            std::shared_ptr<AsyncSlot> slot;
            std::string iface;
            std::atomic<bool> disarmed{false};

            SlotGuard(std::shared_ptr<AsyncSlot> s, std::string ifname)
                : slot(std::move(s)), iface(std::move(ifname)) {}

            SlotGuard(const SlotGuard&) = delete;
            SlotGuard& operator=(const SlotGuard&) = delete;
            SlotGuard(SlotGuard&&) = delete;
            SlotGuard& operator=(SlotGuard&&) = delete;

            ~SlotGuard() {
                if (disarmed.load(std::memory_order_acquire) || !slot) {
                    return;
                }
                bool notify = false;
                {
                    std::lock_guard<std::mutex> lk(slot->mu);
                    if (!slot->done) {
                        slot->res = IpResult{"", "", iface, "", false, "cancelled",
                                             core::ErrorCode::Cancelled};
                        slot->done = true;
                        notify = true;
                    }
                }
                if (notify) {
                    slot->cv.notify_one();
                }
            }
        };
        auto v6_slot = std::make_shared<AsyncSlot>();
        auto guard = std::make_shared<SlotGuard>(v6_slot, opts.iface);

        const bool posted = pool_->try_post(
            [this, &candidates, explicit_iface, &opts, stop, guard](std::stop_token pool_stop) {
                IpResult r = pool_stop.stop_requested()
                                 ? IpResult{"", "", opts.iface, "", false, "cancelled",
                                            core::ErrorCode::Cancelled}
                                 : resolve_family(net::IpFamily::V6, candidates, explicit_iface, opts, stop);
                {
                    std::lock_guard<std::mutex> lk(guard->slot->mu);
                    guard->slot->res = std::move(r);
                    guard->slot->done = true;
                }
                guard->slot->cv.notify_one();
            });

        if (posted) {
            guard.reset();
            out.ipv4 = resolve_family(net::IpFamily::V4, candidates, explicit_iface, opts, stop);
            std::unique_lock<std::mutex> lk(v6_slot->mu);
            v6_slot->cv.wait(lk, [&]() { return v6_slot->done; });
            out.ipv6 = std::move(v6_slot->res);
            return core::Result<ResolveOutput>::ok(std::move(out));
        }

        guard->disarmed.store(true, std::memory_order_release);
        guard.reset();
    }

    if (want_v4) {
        out.ipv4 = resolve_family(net::IpFamily::V4, candidates, explicit_iface, opts, stop);
    }
    if (want_v6) {
        out.ipv6 = resolve_family(net::IpFamily::V6, candidates, explicit_iface, opts, stop);
    }

    return core::Result<ResolveOutput>::ok(std::move(out));
}

IpResult Resolver::resolve_family(net::IpFamily family,
                                  const std::vector<net::NetInterface>& candidates,
                                  const net::NetInterface* explicit_iface,
                                  const ResolveOptions& opts,
                                  std::stop_token stop) const {
    const bool is_explicit = (explicit_iface != nullptr);

    switch (opts.source) {
        case SourceMode::Local: {
            const auto selected = select_best_interface_ip(candidates, family, false, is_explicit);
            if (selected.found) {
                IpResult res;
                res.ip = selected.addr.to_string();
                res.source = "interface";
                res.iface = selected.iface_name;
                res.error_code = core::ErrorCode::Ok;
                return res;
            }
            IpResult res;
            res.iface = opts.iface;
            res.error_code = core::ErrorCode::NoAddressAvailable;
            res.error = std::string("no local ") + std::string(net::ip_family_name(family)) +
                        " address available";
            return res;
        }

        case SourceMode::Auto: {
            const auto selected = select_best_interface_ip(candidates, family, true, is_explicit);
            if (selected.found) {
                IpResult res;
                res.ip = selected.addr.to_string();
                res.source = "interface";
                res.iface = selected.iface_name;
                res.error_code = core::ErrorCode::Ok;
                return res;
            }
            return probe_external(family, explicit_iface, opts.refresh, stop);
        }

        case SourceMode::External:
            return probe_external(family, explicit_iface, opts.refresh, stop);
    }

    IpResult res;
    res.iface = opts.iface;
    res.error_code = core::ErrorCode::InvalidArgument;
    res.error = "unsupported source mode";
    return res;
}

IpResult Resolver::probe_external(net::IpFamily family,
                                  const net::NetInterface* explicit_iface,
                                  bool refresh,
                                  std::stop_token stop) const {
    const std::string iface_name = explicit_iface ? explicit_iface->name : std::string{};
    if (!prober_) {
        IpResult res;
        res.iface = iface_name;
        res.error_code = core::ErrorCode::ProbeFailed;
        res.error = std::string("external ") + std::string(net::ip_family_name(family)) +
                    " prober not configured";
        return res;
    }

    std::optional<net::IpAddr> local_ip;
    if (explicit_iface != nullptr) {
        local_ip = pick_outbound_local_ip(*explicit_iface, family);
    }

    auto pres = prober_->probe(family, iface_name, local_ip, refresh, stop);
    if (!pres.has_value()) {
        IpResult res;
        res.iface = iface_name;
        res.error_code = pres.error().code;
        res.error = pres.error().message;
        return res;
    }

    IpResult res;
    res.ip = std::move(pres.value().ip);
    res.source = "external";
    res.iface = iface_name;
    res.probe = std::move(pres.value().probe_url);
    res.cached = pres.value().cached;
    res.error_code = core::ErrorCode::Ok;
    return res;
}

}  // namespace ippeek::resolver
