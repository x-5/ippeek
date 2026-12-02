#include "test_framework.hpp"

#include "ippeek/core/thread_pool.hpp"
#include "ippeek/net/interface.hpp"
#include "ippeek/net/ip_addr.hpp"
#include "ippeek/net/netlink_linux.hpp"
#include "ippeek/probe/prober.hpp"
#include "ippeek/resolver/resolver.hpp"

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace ippeek;
using namespace ippeek::net;
using namespace ippeek::probe;
using namespace ippeek::resolver;

IpAddr must_ip(std::string_view s) {
    auto parsed = IpAddr::parse(s);
    REQUIRE(parsed.has_value());
    return *parsed;
}

CidrPrefix must_cidr(std::string_view s) {
    auto parsed = CidrPrefix::parse(s);
    REQUIRE(parsed.has_value());
    return *parsed;
}

class FakeInterfaceProvider final : public IInterfaceProvider {
public:
    explicit FakeInterfaceProvider(std::vector<NetInterface> ifaces) : ifaces_(std::move(ifaces)) {}

    core::Result<std::vector<NetInterface>> list() override {
        return core::Result<std::vector<NetInterface>>::ok(ifaces_);
    }

private:
    std::vector<NetInterface> ifaces_;
};

class RecordingProber final : public IExternalProber {
public:
    struct CallRecord {
        IpFamily family{IpFamily::None};
        std::string iface;
        std::optional<IpAddr> local_ip;
        bool refresh{false};
    };

    core::Result<ProbeResult> v4_res{core::Error{core::ErrorCode::ProbeFailed, "no v4"}};
    core::Result<ProbeResult> v6_res{core::Error{core::ErrorCode::ProbeFailed, "no v6"}};
    std::mutex mu;
    std::vector<CallRecord> calls;

    core::Result<ProbeResult> probe(IpFamily family,
                                    std::string_view iface_name,
                                    std::optional<IpAddr> local_ip,
                                    bool refresh,
                                    std::stop_token) override {
        {
            std::lock_guard<std::mutex> lk(mu);
            calls.push_back(CallRecord{family, std::string(iface_name), local_ip, refresh});
        }
        return (family == IpFamily::V6) ? v6_res : v4_res;
    }

    void invalidate(std::string_view) override {}
    ProberMetrics metrics() const override { return {}; }
};

}  // namespace

TEST_CASE("IpAddr strict parse and RFC 5952 formatting") {
    const auto v4 = IpAddr::parse("192.0.2.42");
    REQUIRE(v4.has_value());
    REQUIRE(v4->is_v4());
    REQUIRE(!v4->is_v6());
    REQUIRE_EQ(v4->to_string(), std::string("192.0.2.42"));

    const auto v6 = IpAddr::parse("2001:0db8:0000:0000:0000:0000:0000:0001");
    REQUIRE(v6.has_value());
    REQUIRE(v6->is_v6());
    REQUIRE_EQ(v6->to_string(), std::string("2001:db8::1"));

    // RFC 5952: a single 16-bit 0 field must not be shortened to ::.
    const auto v6_single_zero = IpAddr::parse("2001:0db8:0000:0001:0001:0001:0001:0001");
    REQUIRE(v6_single_zero.has_value());
    REQUIRE_EQ(v6_single_zero->to_string(), std::string("2001:db8:0:1:1:1:1:1"));

    // Strict rejection of whitespace, zones, prefixes, ports, NUL, octal/shorthand.
    REQUIRE(!IpAddr::parse("").has_value());
    REQUIRE(!IpAddr::parse(" 1.2.3.4").has_value());
    REQUIRE(!IpAddr::parse("1.2.3.4 ").has_value());
    REQUIRE(!IpAddr::parse("1.2.3.4\n").has_value());
    REQUIRE(!IpAddr::parse("1.2.3.4/24").has_value());
    REQUIRE(!IpAddr::parse("1.2.3.4:80").has_value());
    REQUIRE(!IpAddr::parse("fe80::1%eth0").has_value());
    REQUIRE(!IpAddr::parse("[::1]").has_value());
    REQUIRE(!IpAddr::parse("127.1").has_value());
    REQUIRE(!IpAddr::parse("010.0.0.1").has_value());
    REQUIRE(!IpAddr::parse("256.0.0.1").has_value());
    REQUIRE(!IpAddr::parse(std::string_view("1.2.3.4\0extra", 13)).has_value());
}

TEST_CASE("IpAddr full IANA classification and is_public coverage") {
    // IPv4 non-public ranges (including 0.0.0.0/8 fix!)
    REQUIRE_EQ(ip_scope_name(must_ip("0.0.0.0").classify()), std::string_view("unspecified"));
    REQUIRE(!must_ip("0.0.0.0").is_public());
    REQUIRE_EQ(ip_scope_name(must_ip("0.0.0.1").classify()), std::string_view("reserved"));
    REQUIRE(!must_ip("0.0.0.1").is_public());
    REQUIRE_EQ(ip_scope_name(must_ip("0.255.255.255").classify()), std::string_view("reserved"));
    REQUIRE(!must_ip("0.255.255.255").is_public());

    REQUIRE_EQ(ip_scope_name(must_ip("10.0.0.1").classify()), std::string_view("private"));
    REQUIRE_EQ(ip_scope_name(must_ip("100.64.0.1").classify()), std::string_view("cgnat"));
    REQUIRE_EQ(ip_scope_name(must_ip("100.127.255.254").classify()), std::string_view("cgnat"));
    REQUIRE_EQ(ip_scope_name(must_ip("127.0.0.1").classify()), std::string_view("loopback"));
    REQUIRE_EQ(ip_scope_name(must_ip("169.254.1.1").classify()), std::string_view("link_local"));
    REQUIRE_EQ(ip_scope_name(must_ip("172.16.0.1").classify()), std::string_view("private"));
    REQUIRE_EQ(ip_scope_name(must_ip("172.31.255.254").classify()), std::string_view("private"));
    REQUIRE_EQ(ip_scope_name(must_ip("192.0.0.1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("192.0.2.1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("192.168.1.1").classify()), std::string_view("private"));
    REQUIRE_EQ(ip_scope_name(must_ip("198.18.0.1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("198.19.255.254").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("198.51.100.1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("203.0.113.1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("224.0.0.1").classify()), std::string_view("multicast"));
    REQUIRE_EQ(ip_scope_name(must_ip("240.0.0.1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("255.255.255.255").classify()), std::string_view("reserved"));

    // IPv4 public boundaries
    REQUIRE(must_ip("1.1.1.1").is_public());
    REQUIRE(must_ip("8.8.8.8").is_public());
    REQUIRE(must_ip("100.63.255.255").is_public());
    REQUIRE(must_ip("100.128.0.1").is_public());
    REQUIRE(must_ip("172.15.255.255").is_public());
    REQUIRE(must_ip("172.32.0.1").is_public());
    REQUIRE(must_ip("198.20.0.1").is_public());

    // IPv6 non-public ranges
    REQUIRE_EQ(ip_scope_name(must_ip("::").classify()), std::string_view("unspecified"));
    REQUIRE_EQ(ip_scope_name(must_ip("::1").classify()), std::string_view("loopback"));
    REQUIRE(must_ip("::ffff:8.8.8.8").is_v4_mapped_v6());
    REQUIRE_EQ(ip_scope_name(must_ip("::ffff:8.8.8.8").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("64:ff9b::8.8.8.8").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("64:ff9b:1::1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("100::1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("2001::1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("2001:2::1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("2001:db8::1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("2002:c000:0201::1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("3fff::1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("3fff:fff:ffff::1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("fc00::1").classify()), std::string_view("private"));
    REQUIRE_EQ(ip_scope_name(must_ip("fd12:3456:789a::1").classify()), std::string_view("private"));
    REQUIRE_EQ(ip_scope_name(must_ip("fe80::1").classify()), std::string_view("link_local"));
    REQUIRE_EQ(ip_scope_name(must_ip("fec0::1").classify()), std::string_view("reserved"));
    REQUIRE_EQ(ip_scope_name(must_ip("ff02::1").classify()), std::string_view("multicast"));

    // IPv6 public boundaries
    REQUIRE(must_ip("2001:4860:4860::8888").is_public());
    REQUIRE(must_ip("2400:3200::1").is_public());
    REQUIRE(must_ip("2606:4700:4700::1111").is_public());
    REQUIRE(must_ip("3fff:1000::1").is_public());
}

TEST_CASE("CidrPrefix boundary matching without shift UB") {
    const auto all_v4 = must_cidr("0.0.0.0/0");
    REQUIRE(all_v4.contains(must_ip("1.2.3.4")));
    REQUIRE(all_v4.contains(must_ip("255.255.255.255")));
    REQUIRE(!all_v4.contains(must_ip("::1")));

    const auto all_v6 = must_cidr("::/0");
    REQUIRE(all_v6.contains(must_ip("2001:4860:4860::8888")));
    REQUIRE(!all_v6.contains(must_ip("1.2.3.4")));

    const auto host_v4 = must_cidr("192.168.1.5/32");
    REQUIRE(host_v4.contains(must_ip("192.168.1.5")));
    REQUIRE(!host_v4.contains(must_ip("192.168.1.6")));

    const auto host_v6 = must_cidr("2001:db8::1/128");
    REQUIRE(host_v6.contains(must_ip("2001:db8::1")));
    REQUIRE(!host_v6.contains(must_ip("2001:db8::2")));

    const auto cgnat = must_cidr("100.64.0.0/10");
    REQUIRE(cgnat.contains(must_ip("100.64.0.0")));
    REQUIRE(cgnat.contains(must_ip("100.127.255.255")));
    REQUIRE(!cgnat.contains(must_ip("100.63.255.255")));
    REQUIRE(!cgnat.contains(must_ip("100.128.0.0")));

    const auto rfc9637 = must_cidr("3fff::/20");
    REQUIRE(rfc9637.contains(must_ip("3fff:0fff:ffff:ffff::1")));
    REQUIRE(!rfc9637.contains(must_ip("3fff:1000::1")));

    // Invalid CIDRs
    REQUIRE(!CidrPrefix::parse("1.2.3.4").has_value());
    REQUIRE(!CidrPrefix::parse("1.2.3.4/33").has_value());
    REQUIRE(!CidrPrefix::parse("::1/129").has_value());
    REQUIRE(!CidrPrefix::parse("1.2.3.4/-1").has_value());
    REQUIRE(!CidrPrefix::parse("1.2.3.4/08").has_value());
    REQUIRE(!CidrPrefix::parse("1.2.3.4/8/8").has_value());
}

TEST_CASE("Virtual interface prefix detection covers all 16 prefixes case-insensitively") {
    const std::vector<std::string> virtuals = {
        "docker0", "DOCKER1", "br-1234", "Br-net", "vethabc", "virbr0",
        "cni0", "flannel.1", "podman0", "kube-ipvs0", "cali1234",
        "cilium_host", "tun0", "tap0", "utun3", "tailscale0", "wg0", "zt0",
    };
    for (const auto& name : virtuals) {
        REQUIRE(is_virtual_interface_name(name));
    }

    const std::vector<std::string> physicals = {"eth0", "ens33", "enp0s3", "wlan0", "bond0", "lo"};
    for (const auto& name : physicals) {
        REQUIRE(!is_virtual_interface_name(name));
    }
}

TEST_CASE("parse_proc_if_inet6 parses valid lines and skips malformed entries") {
    const std::string content =
        "24003200000000000000000000000001 02 40 00 80 eth0\n"
        "24003200000000000000000000000002 02 40 00 01 eth0\r\n"
        "24003200000000000000000000000003 02 40 00 20 eth0\n"
        "fe800000000000000000000000000001 03 40 20 48 eth1\n"
        "short_line 01 02\n"
        "zzzz3200000000000000000000000001 02 40 00 80 eth0\n"
        "24003200000000000000000000000004 02 40 00 NOTHEX eth0\n"
        "\n";

    const auto parsed = LinuxNetlinkInterfaceProvider::parse_proc_if_inet6(content);
    REQUIRE_EQ(parsed.size(), std::size_t{2});
    REQUIRE_EQ(parsed.at("eth0").size(), std::size_t{3});
    REQUIRE_EQ(parsed.at("eth0").at(must_ip("2400:3200::1")), kIfaFlagPermanent);
    REQUIRE_EQ(parsed.at("eth0").at(must_ip("2400:3200::2")), kIfaFlagTemporary);
    REQUIRE_EQ(parsed.at("eth0").at(must_ip("2400:3200::3")), kIfaFlagDeprecated);
    REQUIRE_EQ(parsed.at("eth1").at(must_ip("fe80::1")),
               static_cast<std::uint32_t>(kIfaFlagTentative | kIfaFlagDadFailed));
}

TEST_CASE("LinuxNetlinkInterfaceProvider lists host loopback and NetlinkWatcher stops cleanly") {
    LinuxNetlinkInterfaceProvider provider;
    auto list_res = provider.list();
    REQUIRE(list_res.has_value());

    bool found_lo = false;
    for (const auto& ni : list_res.value()) {
        if (ni.loopback) {
            for (const auto& a : ni.addrs) {
                if (a.addr == must_ip("127.0.0.1")) {
                    found_lo = true;
                }
            }
        }
    }
    REQUIRE(found_lo);

    NetlinkWatcher watcher;
    auto start_res = watcher.start([](const NetlinkEvent&) {});
    if (start_res.has_value()) {
        REQUIRE(watcher.running());
        const auto t0 = std::chrono::steady_clock::now();
        watcher.stop();
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - t0)
                                    .count();
        REQUIRE(!watcher.running());
        REQUIRE(elapsed_ms < 500);
    }
}

TEST_CASE("Resolver fixes cross-interface Local mode inversion bug and prefers global best") {
    // eth0 has only Link-Local fe80::1; eth1 has ULA fd00::10 (higher tier).
    // Global cross-interface scoring MUST choose eth1 over eth0!
    NetInterface eth0;
    eth0.index = 2;
    eth0.name = "eth0";
    eth0.up = true;
    eth0.addrs.push_back(InterfaceAddr{must_ip("fe80::1"), 64, kIfaFlagPermanent});
    eth0.addrs.push_back(InterfaceAddr{must_ip("169.254.10.1"), 16, 0});

    NetInterface eth1;
    eth1.index = 3;
    eth1.name = "eth1";
    eth1.up = true;
    eth1.addrs.push_back(InterfaceAddr{must_ip("fd00::10"), 64, kIfaFlagPermanent});
    eth1.addrs.push_back(InterfaceAddr{must_ip("192.168.10.2"), 24, 0});

    auto provider = std::make_shared<FakeInterfaceProvider>(std::vector<NetInterface>{eth0, eth1});
    Resolver resolver(provider, nullptr);

    ResolveOptions opts;
    opts.version = "all";
    opts.source = SourceMode::Local;
    auto res = resolver.resolve(opts);
    REQUIRE(res.has_value());
    REQUIRE(res.value().ipv4.has_value());
    REQUIRE(res.value().ipv6.has_value());
    REQUIRE_EQ(res.value().ipv4->ip, std::string("192.168.10.2"));
    REQUIRE_EQ(res.value().ipv4->iface, std::string("eth1"));
    REQUIRE_EQ(res.value().ipv4->source, std::string("interface"));
    REQUIRE_EQ(res.value().ipv6->ip, std::string("fd00::10"));
    REQUIRE_EQ(res.value().ipv6->iface, std::string("eth1"));
}

TEST_CASE("Resolver honors IPv6 flags, default route priority, and physical over virtual") {
    // eth0: deprecated + tentative + dad_failed + temporary public
    NetInterface eth0;
    eth0.index = 2;
    eth0.name = "eth0";
    eth0.up = true;
    eth0.addrs.push_back(InterfaceAddr{must_ip("2400:3200::dead"), 64, kIfaFlagDeprecated});
    eth0.addrs.push_back(InterfaceAddr{must_ip("2400:3200::beef"), 64, kIfaFlagTentative});
    eth0.addrs.push_back(InterfaceAddr{must_ip("2400:3200::cafe"), 64, kIfaFlagDadFailed});
    eth0.addrs.push_back(InterfaceAddr{must_ip("2400:3200::1e3a"), 64, kIfaFlagTemporary});
    eth0.addrs.push_back(InterfaceAddr{must_ip("1.1.1.10"), 24, 0});

    // docker0 (virtual): stable public IPv6
    NetInterface docker0;
    docker0.index = 3;
    docker0.name = "docker0";
    docker0.up = true;
    docker0.is_virtual = true;
    docker0.addrs.push_back(InterfaceAddr{must_ip("2400:3200::100"), 64, kIfaFlagPermanent});

    // eth2 (physical + default route v4): same public tier v4 as eth0, must win over eth0!
    NetInterface eth2;
    eth2.index = 4;
    eth2.name = "eth2";
    eth2.up = true;
    eth2.default_route_v4 = true;
    eth2.addrs.push_back(InterfaceAddr{must_ip("8.8.4.4"), 24, 0});
    // Stable public v6 on physical eth2 must beat docker0's stable public v6
    eth2.addrs.push_back(InterfaceAddr{must_ip("2400:3200::200"), 64, kIfaFlagPermanent});

    auto provider = std::make_shared<FakeInterfaceProvider>(
        std::vector<NetInterface>{eth0, docker0, eth2});
    auto pool = std::make_shared<core::ThreadPool>(2, 16);
    Resolver resolver(provider, nullptr, pool);

    ResolveOptions opts;
    opts.version = "all";
    opts.source = SourceMode::Auto;
    auto res = resolver.resolve(opts);
    REQUIRE(res.has_value());
    REQUIRE_EQ(res.value().ipv4->ip, std::string("8.8.4.4"));
    REQUIRE_EQ(res.value().ipv4->iface, std::string("eth2"));
    REQUIRE_EQ(res.value().ipv6->ip, std::string("2400:3200::200"));
    REQUIRE_EQ(res.value().ipv6->iface, std::string("eth2"));
}

TEST_CASE("Resolver explicit interface, loopback/down allowance, and Auto fallback to external prober") {
    NetInterface lo;
    lo.index = 1;
    lo.name = "lo";
    lo.up = true;
    lo.loopback = true;
    lo.addrs.push_back(InterfaceAddr{must_ip("127.0.0.1"), 8, 0});
    lo.addrs.push_back(InterfaceAddr{must_ip("::1"), 128, 0});

    NetInterface eth0;
    eth0.index = 2;
    eth0.name = "eth0";
    eth0.up = true;
    eth0.addrs.push_back(InterfaceAddr{must_ip("10.0.0.5"), 24, 0});
    // Deprecated public IPv6 must NOT satisfy Auto mode; should fall back to external probe.
    eth0.addrs.push_back(InterfaceAddr{must_ip("2400:3200::99"), 64, kIfaFlagDeprecated});
    eth0.addrs.push_back(InterfaceAddr{must_ip("fd00::5"), 64, kIfaFlagPermanent});

    auto provider = std::make_shared<FakeInterfaceProvider>(std::vector<NetInterface>{lo, eth0});
    auto prober = std::make_shared<RecordingProber>();
    prober->v4_res = core::Result<ProbeResult>::ok(ProbeResult{"203.0.114.10", "http://probe4", false});
    prober->v6_res = core::Result<ProbeResult>::ok(ProbeResult{"2606:4700::1", "http://probe6", true});

    Resolver resolver(provider, prober);

    // Nonexistent interface
    {
        ResolveOptions opts;
        opts.iface = "nope0";
        auto r = resolver.resolve(opts);
        REQUIRE(!r.has_value());
        REQUIRE_EQ(core::error_code_name(r.error().code), std::string_view("interface_not_found"));
    }

    // Explicit loopback in Local mode
    {
        ResolveOptions opts;
        opts.iface = "lo";
        opts.source = SourceMode::Local;
        auto r = resolver.resolve(opts);
        REQUIRE(r.has_value());
        REQUIRE_EQ(r.value().ipv4->ip, std::string("127.0.0.1"));
        REQUIRE_EQ(r.value().ipv6->ip, std::string("::1"));
    }

    // Explicit eth0 in Auto mode: private v4 & deprecated public v6 => falls back to prober with outbound local IP
    {
        ResolveOptions opts;
        opts.iface = "eth0";
        opts.source = SourceMode::Auto;
        opts.refresh = true;
        auto r = resolver.resolve(opts);
        REQUIRE(r.has_value());
        REQUIRE_EQ(r.value().ipv4->ip, std::string("203.0.114.10"));
        REQUIRE_EQ(r.value().ipv4->source, std::string("external"));
        REQUIRE_EQ(r.value().ipv6->ip, std::string("2606:4700::1"));
        REQUIRE_EQ(r.value().ipv6->cached, true);

        REQUIRE_EQ(prober->calls.size(), std::size_t{2});
        for (const auto& c : prober->calls) {
            REQUIRE_EQ(c.iface, std::string("eth0"));
            REQUIRE(c.refresh);
            REQUIRE(c.local_ip.has_value());
            if (c.family == IpFamily::V4) {
                REQUIRE_EQ(c.local_ip->to_string(), std::string("10.0.0.5"));
            } else {
                REQUIRE_EQ(c.local_ip->to_string(), std::string("fd00::5"));
            }
        }
    }

    // parse_source_mode checks
    SourceMode m = SourceMode::Auto;
    REQUIRE(parse_source_mode("AUTO", m) && m == SourceMode::Auto);
    REQUIRE(parse_source_mode("local", m) && m == SourceMode::Local);
    REQUIRE(parse_source_mode("External", m) && m == SourceMode::External);
    REQUIRE(!parse_source_mode("invalid", m));
}

IPPEEK_TEST_MAIN()
