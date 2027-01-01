use crate::raw::{RawAutoRoute, RawConfig, RawDns, RawNspValue, RawTun};
use meow_common::{OutboundTcpKeepalive, minclash_instance};
use std::time::Duration;

const DOH: [&str; 3] = [
    "https://1.1.1.1/dns-query",
    "https://1.0.0.1/dns-query",
    "https://[2606:4700:4700::1111]/dns-query",
];

pub(super) fn enabled() -> bool {
    std::env::var("MINCLASH_MODULE_TRIAL").as_deref() == Ok("1")
}

pub(super) fn outbound_tcp_keepalive(config: OutboundTcpKeepalive) -> OutboundTcpKeepalive {
    // The supervisor only passes a mode after checking the kernel options.
    // Resolve it on every config load so controller writes retain the session policy.
    let (idle, interval) = match std::env::var("MINCLASH_TCP_KEEPALIVE").as_deref() {
        Ok("conservative") => (180, 30),
        Ok("balanced") => (120, 20),
        Ok("aggressive") => (60, 15),
        _ => return OutboundTcpKeepalive { enabled: false, ..config },
    };
    OutboundTcpKeepalive {
        enabled: true,
        idle: Duration::from_secs(idle),
        interval: Duration::from_secs(interval),
        probes: 3,
    }
}

pub(super) fn prepare(config: &mut RawConfig) -> anyhow::Result<()> {
    let has_endpoint = |value: &Option<String>| value.as_ref().is_some_and(|name| !name.is_empty());
    if [&config.external_controller, &config.external_controller_tls,
        &config.external_controller_unix, &config.external_controller_pipe,
        &config.external_ui, &config.external_ui_url, &config.secret]
        .into_iter().any(has_endpoint)
        || config.allow_lan == Some(true)
        || config.routing_mark.is_some()
        || [config.port, config.socks_port, config.mixed_port, config.redir_port, config.tproxy_port]
            .into_iter().flatten().any(|port| port != 0)
        || config.listeners.as_ref().is_some_and(|listeners| !listeners.is_empty())
    {
        anyhow::bail!("MinClash Rust trial uses only the module's local Unix controller and TUN listener");
    }

    // The App writes every profile itself. Surge modules, scripts and MITM
    // rewrite traffic outside its rule view, and core-side subscriptions fetch
    // profiles the App never checked.
    let empty_script = |script: &crate::surge_modules::ScriptList| {
        serde_json::to_value(script).is_ok_and(|value| match value {
            serde_json::Value::Null => true,
            serde_json::Value::Array(lines) => lines.is_empty(),
            serde_json::Value::String(text) => text.trim().is_empty(),
            _ => false,
        })
    };
    if config.module.as_ref().is_some_and(|entries| !entries.is_empty())
        || config.script.as_ref().is_some_and(|script| !empty_script(script))
        || config.mitm.is_some()
        || config.subscriptions.as_ref().is_some_and(|subs| !subs.is_empty())
    {
        anyhow::bail!("MinClash Rust trial does not run module, script, mitm or subscriptions");
    }
    let inline_nodes = config.proxy_providers.iter().flatten()
        .filter(|(_, provider)| provider.provider_type == "inline")
        .flat_map(|(_, provider)| provider.payload.iter().flatten());
    if config.proxies.iter().flatten().chain(inline_nodes).any(tailscale_accepts_inbound) {
        anyhow::bail!("MinClash Rust trial uses tailscale only as an outbound node");
    }

    let rules = config.rules.iter().flatten()
        .chain(config.sub_rules.iter().flat_map(|rules| rules.values().flatten()));
    for rule in rules {
        if rule.split([',', '(']).map(str::trim).any(|part| {
            let token = part.to_ascii_uppercase();
            token.starts_with("PROCESS-PATH")
        }) {
            anyhow::bail!("MinClash Rust trial identifies Android apps by package and UID, without process paths");
        }
    }

    validate_tun(config.tun.as_ref().ok_or_else(|| anyhow::anyhow!("MinClash Rust trial needs the App-managed TUN"))?)?;
    for (name, provider) in config.proxy_providers.iter_mut().flatten() {
        if provider.provider_type == "inline" {
            if !provider.payload.as_ref().is_some_and(|nodes| !nodes.is_empty()) {
                anyhow::bail!("inline proxy-provider '{name}' needs a non-empty list of nodes");
            }
            // An inline provider changes only on profile reload.
            provider.interval = Some(0);
        }
    }
    meow_common::process_lookup::enable_inbound_process_info();
    // Read before the module fills in default upstreams the profile never named.
    let profile_bootstrap = profile_bootstrap(config.dns.as_ref());
    if let Some(dns) = config.dns.as_mut() {
        // Android may resolve on behalf of a bypassed socket. Synthetic
        // addresses cannot be routed outside the TUN. Apply on reload too.
        if std::env::var("MINCLASH_GAME_COMPAT").as_deref() == Ok("1") {
            dns.enhanced_mode = Some("redir-host".into());
        }
        if has_endpoint(&dns.listen) {
            anyhow::bail!("MinClash Rust trial supports DNS through TUN only");
        }
        drop_system_upstreams(dns);
        // The App can omit upstreams. Preserve Mihomo's defaults in that case.
        dns.nameserver.get_or_insert_with(|| vec!["https://doh.pub/dns-query".into(), "tls://223.5.5.5:853".into()]);
        dns.default_nameserver.get_or_insert_with(|| ["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"]
            .into_iter().map(str::to_owned).collect());
        if let Some(fixed) = &minclash_instance::current().fixed {
            if dns.minclash_private_apps.is_some() {
                anyhow::bail!("private app DNS belongs to the phone, not to the share instance");
            }
            dns.fake_ip_range = Some(fixed.fake_ip.into());
            // The App never sets an IPv6 pool. One copied from the phone would overlap.
            dns.fake_ip_range6 = None;
        }
    }
    if config.dns.as_ref().is_some_and(|dns| dns.minclash_private_apps.is_some()) {
        if meow_common::minclash_protection::policy().strict_dns.is_some() {
            anyhow::bail!("private app DNS conflicts with strict DNS");
        }
        if !config.dns.as_ref().is_some_and(|d| d.enable == Some(true))
            || !config.tun.as_ref().and_then(|t| t.dns_hijack.as_ref()).is_some_and(|h| h.iter().any(|x| x == "any:53")) {
            anyhow::bail!("private app DNS requires enabled TUN DNS hijack");
        }
    }
    // Without an enabled core DNS the resolver falls back to Android's system
    // resolver, which queries through the TUN it is serving. Strict DNS
    // replaces the block below.
    if meow_common::minclash_protection::policy().strict_dns.is_none()
        && !config.dns.as_ref().is_some_and(|dns| dns.enable == Some(true))
    {
        anyhow::bail!("MinClash Rust trial needs `dns.enable: true`");
    }
    if let Some(policy) = &meow_common::minclash_protection::policy().strict_dns {
        let use_hosts = config.dns.as_ref().and_then(|dns| dns.use_hosts).unwrap_or(true);
        let bootstrap = strict_bootstrap(policy.bootstrap, profile_bootstrap);
        config.dns = Some(serde_json::from_value::<RawDns>(serde_json::json!({
            "enable": true,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "use-hosts": use_hosts,
            "use-system-hosts": false,
            "default-nameserver": ["rcode://refused"],
            "nameserver": DOH,
            "direct-nameserver": DOH,
            "proxy-server-nameserver": bootstrap,
        }))?);
    }
    Ok(())
}

/// The strict DNS `proxy-server-nameserver`. Direct Cloudflare is blocked on
/// some networks, so the profile's own upstreams join it. The resolver races
/// them all, and an unreachable one does not delay the others.
fn strict_bootstrap(allowed: bool, profile: Vec<String>) -> Vec<String> {
    if !allowed {
        return vec!["rcode://refused".to_owned()];
    }
    let mut urls: Vec<String> = DOH.iter().map(|url| (*url).to_owned()).collect();
    for url in profile {
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    urls
}

/// At most this many profile upstreams join the strict DNS bootstrap.
const MAX_PROFILE_BOOTSTRAP: usize = 4;

/// Upstreams from the profile that strict DNS may use to look up node names
/// before any proxy is up: the node DNS (`proxy-server-nameserver`), or the
/// main `nameserver` when the node DNS names none, as Mihomo falls back.
fn profile_bootstrap(dns: Option<&RawDns>) -> Vec<String> {
    let Some(dns) = dns else { return Vec::new() };
    let usable = |list: Option<&Vec<String>>| {
        let mut urls: Vec<String> = Vec::new();
        for url in list.into_iter().flatten().filter_map(|url| bootstrap_upstream(url)) {
            // Cloudflare is always in the list; do not let it take a slot.
            if !urls.contains(&url) && !DOH.contains(&url.as_str()) {
                urls.push(url);
            }
        }
        urls
    };
    let mut urls = usable(dns.proxy_server_nameserver.as_ref());
    if urls.is_empty() {
        urls = usable(dns.nameserver.as_ref());
    }
    urls.truncate(MAX_PROFILE_BOOTSTRAP);
    urls
}

/// An encrypted upstream at a fixed public address that is dialed directly.
/// A host name would need another resolver, which strict DNS refuses, and
/// plain DNS would show the names to the local network.
fn bootstrap_upstream(url: &str) -> Option<String> {
    use meow_dns::{HostOrIp, NameServerUrl};
    let url = url.trim();
    // Profiles mark direct encrypted upstreams with Mihomo's `#DIRECT`. It is
    // not an SNI, and the bootstrap dials directly anyway.
    let url = url.strip_suffix("#DIRECT").unwrap_or(url);
    // Any other fragment may be a Mihomo proxy tag, which the DNS parser
    // turns into `?proxy=` only later. Dialing it directly would bypass the
    // proxy and send the tag as the TLS server name.
    if url.contains('#') {
        return None;
    }
    let entry = meow_dns::NameServerEntry::parse(url).ok()?;
    let (NameServerUrl::Https { addr: HostOrIp::Ip(ip), .. }
        | NameServerUrl::Tls { addr: HostOrIp::Ip(ip), .. }
        | NameServerUrl::Quic { addr: HostOrIp::Ip(ip), .. }) = entry.url
    else {
        return None;
    };
    // Only public addresses: another network may reuse a private one, and
    // the fake-ip pool would need the TUN.
    let local = match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_private()
                || v4.is_multicast() || v4.is_broadcast()
                || (a == 100 && b & 0xc0 == 64)
                || (a == 198 && b & 0xfe == 18)
        }
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
            || v6.segments()[0] & 0xffc0 == 0xfe80
            || v6.segments()[0] & 0xfe00 == 0xfc00
            || v6.to_ipv4_mapped().is_some(),
    };
    (entry.proxy.is_none() && !local).then(|| url.to_owned())
}

/// A tailscale node that accepts or advertises inbound tailnet traffic, which
/// would reach the phone without passing the TUN rules.
pub(super) fn tailscale_accepts_inbound(node: &std::collections::HashMap<String, serde_json::Value>) -> bool {
    if node.get("type").and_then(|v| v.as_str()) != Some("tailscale") {
        return false;
    }
    let on = |key: &str| node.get(key).and_then(|v| v.as_bool()) == Some(true);
    let routes = node.get("advertise-routes").is_some_and(|v| match v {
        serde_json::Value::Null => false,
        serde_json::Value::Array(routes) => !routes.is_empty(),
        _ => true,
    });
    on("inbound") || on("advertise-exit-node") || routes
}

/// Android has no resolv.conf for `system` to read, so such an upstream never
/// answers. Drop it and let an emptied list fall back to the module defaults.
fn drop_system_upstreams(dns: &mut RawDns) {
    let is_system = |url: &str| {
        meow_dns::NameServerEntry::parse(url)
            .is_ok_and(|entry| matches!(entry.url, meow_dns::NameServerUrl::System))
    };
    let mut dropped = false;
    for list in [&mut dns.default_nameserver, &mut dns.nameserver, &mut dns.fallback,
        &mut dns.proxy_server_nameserver, &mut dns.direct_nameserver]
    {
        if let Some(urls) = list.as_mut() {
            let before = urls.len();
            urls.retain(|url| !is_system(url));
            dropped |= urls.len() != before;
            if urls.is_empty() && before != 0 {
                *list = None;
            }
        }
    }
    for policy in [&mut dns.nameserver_policy, &mut dns.proxy_server_nameserver_policy] {
        let Some(map) = policy.as_mut() else { continue };
        map.retain(|_, value| {
            let keep = match value {
                RawNspValue::One(url) => !is_system(url),
                RawNspValue::Many(urls) => {
                    let before = urls.len();
                    urls.retain(|url| !is_system(url));
                    dropped |= urls.len() != before;
                    !urls.is_empty() || before == 0
                }
            };
            dropped |= !keep;
            keep
        });
    }
    if dropped {
        tracing::warn!("dns: dropped `system` upstreams; Android has no system resolver list for the module");
    }
}

fn validate_tun(tun: &RawTun) -> anyhow::Result<()> {
    let instance = minclash_instance::current();
    if !tun.enable || tun.device.as_deref() != Some(instance.device) || tun.inet6_address.is_none() {
        anyhow::bail!("MinClash Rust trial needs an enabled dual-stack {} TUN", instance.device);
    }
    if let Some(fixed) = &instance.fixed {
        let only = |value: &serde_json::Value, want: &str| value.as_str() == Some(want)
            || value.as_array().is_some_and(|list| list.len() == 1 && list[0].as_str() == Some(want));
        if tun.inet4_address.as_ref().is_some_and(|v| !only(v, fixed.inet4))
            || !tun.inet6_address.as_ref().is_some_and(|v| only(v, fixed.inet6))
        {
            anyhow::bail!("MinClash share TUN needs the addresses {} and {}", fixed.inet4, fixed.inet6);
        }
    }
    if !matches!(tun.auto_route, Some(RawAutoRoute::Enabled(true)))
        || tun.auto_detect_interface.as_ref().and_then(serde_json::Value::as_bool) != Some(true)
        || tun.strict_route.as_ref().and_then(serde_json::Value::as_bool) != Some(true)
        || tun.stack.as_ref().is_some_and(|stack| stack.as_str() != Some("mips"))
        || tun.outbound_interface.is_some()
        || tun.route_address.is_some() || tun.route_exclude_address.is_some()
        || tun.include_uid.is_some() || tun.exclude_uid.is_some()
        || tun.extra.len() != 2
        || tun.extra.get("iproute2-table-index").and_then(|value| value.0.as_u64()) != Some(instance.table)
        || tun.extra.get("iproute2-rule-index").and_then(|value| value.0.as_u64()) != Some(instance.rule)
    {
        anyhow::bail!("MinClash Rust trial requires the default App TUN routing policy and stack");
    }
    Ok(())
}

// Retain the original TUN block in the raw config for controller saves.
pub(super) fn tun_for_supervisor(tun: &RawTun) -> anyhow::Result<RawTun> {
    validate_tun(tun)?;
    let mut managed = tun.clone();
    managed.auto_route = Some(RawAutoRoute::Enabled(false));
    managed.auto_detect_interface = None;
    managed.strict_route = None;
    managed.stack = None;
    if let Some(fixed) = &minclash_instance::current().fixed {
        // Never derive the subnet from a range the profile could change.
        managed.inet4_address = Some(fixed.inet4.into());
    }
    if meow_common::minclash_protection::policy().strict_dns.is_some() {
        managed.dns_hijack = Some(vec!["any:53".into()]);
    }
    managed.extra.clear();
    Ok(managed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(yaml: &str) -> RawConfig {
        crate::parse_raw_yaml(yaml).expect("test profile parses")
    }

    #[test]
    fn rejects_core_side_modules_and_subscriptions() {
        for extra in [
            "module:\n  - https://example.com/a.sgmodule\n",
            "subscriptions:\n  - name: feed\n    url: https://example.com/feed.yaml\n",
            "proxies:\n  - {name: ts, type: tailscale, inbound: true}\n",
            "proxies:\n  - {name: ts, type: tailscale, advertise-exit-node: true}\n",
            "proxies:\n  - {name: ts, type: tailscale, advertise-routes: [10.0.0.0/8]}\n",
            "proxy-providers:\n  p:\n    type: inline\n    payload:\n      - {name: ts, type: tailscale, inbound: true}\n",
            "script:\n  - \"a = type=http-request,pattern=^https://x,script-path=a.js\"\n",
        ] {
            let mut config = raw(extra);
            let err = prepare(&mut config).expect_err(extra);
            assert!(!err.to_string().contains("TUN"), "{extra}: rejected before the TUN check: {err}");
        }
    }

    #[test]
    fn empty_script_and_outbound_tailscale_pass_the_feature_check() {
        for yaml in [
            "script: []\n",
            "proxies:\n  - {name: ts, type: tailscale, advertise-routes: null, inbound: false}\n",
        ] {
            let mut config = raw(yaml);
            // The next check wants the App-managed TUN.
            let err = prepare(&mut config).expect_err(yaml);
            assert!(err.to_string().contains("TUN"), "{yaml}: {err}");
        }
    }

    #[test]
    fn drops_system_upstreams_and_falls_back() {
        let mut dns: RawDns = serde_json::from_value(serde_json::json!({
            "enable": true,
            "nameserver": ["system", "tls://1.1.1.1"],
            "direct-nameserver": ["system://"],
            "nameserver-policy": {"example.com": "system", "example.org": ["dhcp://system", "8.8.8.8"]},
        }))
        .unwrap();
        drop_system_upstreams(&mut dns);
        assert_eq!(dns.nameserver.as_deref(), Some(&["tls://1.1.1.1".to_owned()][..]));
        assert!(dns.direct_nameserver.is_none());
        let policy = dns.nameserver_policy.unwrap();
        assert!(!policy.contains_key("example.com"));
        assert!(matches!(policy.get("example.org"), Some(RawNspValue::Many(urls)) if urls == &["8.8.8.8"]));
    }

    fn dns(value: serde_json::Value) -> RawDns {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn bootstrap_keeps_only_direct_encrypted_ip_upstreams() {
        for kept in [
            "https://223.5.5.5/dns-query",
            "https://223.5.5.5/dns-query#DIRECT",
            "tls://1.12.12.12:853",
            "https://[2400:3200::1]/dns-query",
            "https://223.6.6.6/dns-query?h3=prefer",
        ] {
            let want = kept.strip_suffix("#DIRECT").unwrap_or(kept);
            assert_eq!(bootstrap_upstream(kept).as_deref(), Some(want), "{kept}");
        }
        for dropped in [
            "223.5.5.5",
            "udp://223.5.5.5",
            "tcp://223.5.5.5",
            "system",
            "dhcp://system",
            "rcode://refused",
            "https://dns.alidns.com/dns-query",
            "tls://dot.pub",
            "https://223.5.5.5/dns-query?proxy=Node",
            "https://127.0.0.1/dns-query",
            "https://0.0.0.0/dns-query",
            "https://169.254.1.1/dns-query",
            "https://198.18.0.2/dns-query",
            "https://[::1]/dns-query",
            "https://[fe80::1]/dns-query",
            "https://[::ffff:127.0.0.1]/dns-query",
            // Mihomo proxy tags, or an SNI that cannot be told apart from one.
            "https://8.8.8.8/dns-query#PROXY",
            "tls://9.9.9.9:853#节点选择",
            "https://8.8.8.8/dns-query#REJECT",
            "https://1.12.12.12/dns-query#doh.pub",
            "https://192.168.1.1/dns-query",
            "https://10.0.0.1/dns-query",
            "https://172.16.0.1/dns-query",
            "https://100.64.0.1/dns-query",
            "https://[fd00::1]/dns-query",
            "not a url",
        ] {
            assert_eq!(bootstrap_upstream(dropped), None, "{dropped}");
        }
    }

    #[test]
    fn bootstrap_prefers_node_dns_and_falls_back_to_main_dns() {
        let node = dns(serde_json::json!({
            "proxy-server-nameserver": ["https://223.5.5.5/dns-query#DIRECT", "https://1.1.1.1/dns-query#DIRECT",
                "https://dns.alidns.com/dns-query"],
            "nameserver": ["tls://1.12.12.12"],
        }));
        assert_eq!(profile_bootstrap(Some(&node)), ["https://223.5.5.5/dns-query"]);

        // Node DNS that names only host names still counts as unset.
        let main = dns(serde_json::json!({
            "proxy-server-nameserver": ["https://dns.alidns.com/dns-query"],
            "nameserver": ["https://doh.pub/dns-query", "tls://1.12.12.12", "114.114.114.114"],
        }));
        assert_eq!(profile_bootstrap(Some(&main)), ["tls://1.12.12.12"]);

        assert!(profile_bootstrap(None).is_empty());
        assert!(profile_bootstrap(Some(&dns(serde_json::json!({"enable": true})))).is_empty());

        let mut node_dns = vec!["https://1.1.1.1/dns-query#DIRECT".to_owned()];
        node_dns.extend((1..=6).map(|n| format!("https://223.5.5.{n}/dns-query")));
        node_dns.push("https://223.5.5.1/dns-query#DIRECT".to_owned());
        let many = dns(serde_json::json!({"proxy-server-nameserver": node_dns}));
        let picked = profile_bootstrap(Some(&many));
        // Cloudflare is already in the list and takes no slot.
        assert_eq!(picked, (1..=4).map(|n| format!("https://223.5.5.{n}/dns-query")).collect::<Vec<_>>());
    }

    #[test]
    fn strict_bootstrap_adds_profile_upstreams_to_cloudflare() {
        assert_eq!(strict_bootstrap(false, vec!["https://223.5.5.5/dns-query".into()]), ["rcode://refused"]);
        assert_eq!(strict_bootstrap(true, Vec::new()), DOH);
        let urls = strict_bootstrap(true,
            vec!["https://1.1.1.1/dns-query".into(), "https://223.5.5.5/dns-query".into()]);
        assert_eq!(urls[..DOH.len()], DOH);
        assert_eq!(urls[DOH.len()..], ["https://223.5.5.5/dns-query"]);
        // The result must load as the resolver's upstream list.
        for url in &urls {
            meow_dns::NameServerEntry::parse(url).expect(url);
        }
    }
}
