//! Configuration schema, validation, diffing, and transactional state for Bramble.

pub mod path;
pub mod render;
pub mod schema;
pub mod store;

pub use path::{PathOption, complete_path, complete_path_options};
pub use render::{render_commands, render_curly, render_diff, render_json};
pub use schema::{
    AcmeChallengeType, AcmeConfig, AcmeDnsConfig, AcmeDnsProvider, Config, ConfigError, DdnsConfig,
    DdnsProvider, EdlConfig, FirewallAction, FlowtableOffloadMode, GeoIpConfig, NetflowConfig,
    NetflowVersion, NetwatchHostConfig, NetwatchMode, QosInterfaceConfig, REDACTED,
    SyslogHostConfig, SyslogLevel, SystemConfig, UserLevel, hash_password, verify_password,
};
pub use store::{ConfigStore, Revision};

#[cfg(test)]
mod tests {
    use super::*;

    fn tok(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn default_config_roundtrips_json() {
        let cfg = Config::default();
        let json = render_json(&cfg).expect("serialize default config");
        let parsed: Config = serde_json::from_str(&json).expect("deserialize default config");
        assert_eq!(cfg, parsed);
        assert_eq!(parsed.system.host_name, "bramble");
    }

    #[test]
    fn set_commit_compare_and_rollback() {
        let mut store = ConfigStore::default();
        store.set(&tok("system host-name router")).unwrap();
        store.set(&tok("interfaces ethernet eth0 address dhcp")).unwrap();
        store.set(&tok("interfaces ethernet eth1 address 10.10.1.1/24")).unwrap();
        store.set(&tok("firewall zone wan interface eth0")).unwrap();
        store.set(&tok("firewall zone lan interface eth1")).unwrap();
        store
            .set(&tok("firewall policy from lan to wan default-action accept"))
            .unwrap();

        assert!(store.is_dirty());
        assert!(store.compare().contains("+ set system host-name router"));

        let rev = store.commit().unwrap().expect("should create rev 1");
        assert_eq!(rev, 1);
        assert!(!store.is_dirty());
        assert_eq!(store.running().system.host_name, "router");

        store.set(&tok("system host-name router-v2")).unwrap();
        store.commit().unwrap();
        assert_eq!(store.running().system.host_name, "router-v2");

        store.rollback(1).unwrap();
        assert_eq!(store.running().system.host_name, "bramble");
    }

    #[test]
    fn validation_rejects_duplicate_interface_zone_and_local_redef() {
        let mut store = ConfigStore::default();
        store.set(&tok("firewall zone wan interface eth0")).unwrap();
        store.set(&tok("firewall zone lan interface eth0")).unwrap();
        assert!(store.commit().is_err());

        store.discard();
        store.set(&tok("firewall zone local interface eth0")).unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn load_file_supports_set_command_scripts() {
        let dir = std::env::temp_dir();
        let path = dir.join("bramble_test_load.txt");
        std::fs::write(
            &path,
            "# test config\nset system host-name lab-gw\nset interfaces ethernet eth0 address dhcp\n",
        )
        .unwrap();

        let mut store = ConfigStore::default();
        store.load_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(store.candidate().system.host_name, "lab-gw");
        assert_eq!(
            store.candidate().interfaces.ethernet["eth0"].address,
            vec!["dhcp"]
        );
    }

    #[test]
    fn ethernet_hw_id_and_mac_validation() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("interfaces ethernet eth0 hw-id AA:BB:CC:DD:EE:FF"))
            .unwrap();
        store
            .set(&tok("interfaces ethernet eth0 mac 02-11-22-33-44-55"))
            .unwrap();
        let eth0 = &store.candidate().interfaces.ethernet["eth0"];
        assert_eq!(eth0.hw_id.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(eth0.mac.as_deref(), Some("02:11:22:33:44:55"));

        store
            .set(&tok("interfaces ethernet eth0 mac 021122334466"))
            .unwrap();
        assert_eq!(
            store.candidate().interfaces.ethernet["eth0"].mac.as_deref(),
            Some("02:11:22:33:44:66")
        );

        assert!(
            store
                .set(&tok("interfaces ethernet eth0 hw-id not-a-mac"))
                .is_err()
        );
        assert!(
            store
                .set(&tok("interfaces ethernet eth0 hw-id 0211223344"))
                .is_err()
        );
    }

    #[test]
    fn system_login_user_hashes_and_verifies_password() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("system login user admin password secret-pass"))
            .unwrap();
        store
            .set(&tok(
                "system login user admin ssh-key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@laptop",
            ))
            .unwrap();
        store.commit().unwrap();

        let user = &store.running().system.login.user["admin"];
        let hash = user.encrypted_password.as_deref().unwrap();
        assert_ne!(hash, "secret-pass");
        assert!(verify_password(hash, "secret-pass"));
        assert!(!verify_password(hash, "wrong-pass"));
        assert_eq!(
            user.ssh_keys,
            vec![
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@laptop"
            ]
        );

        assert!(store.set(&tok("system login user admin ssh-key not-a-key")).is_err());
        store
            .delete(&tok(
                "system login user admin ssh-key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@laptop",
            ))
            .unwrap();
        assert!(store.candidate().system.login.user["admin"].ssh_keys.is_empty());
    }

    #[test]
    fn system_time_zone_validates_and_renders_commands() {
        let mut store = ConfigStore::default();
        assert!(store.set(&tok("system time-zone Mars/Olympus")).is_err());

        store.set(&tok("system time-zone America/Chicago")).unwrap();
        store.set(&tok("system ntp server pool.ntp.org")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set system time-zone America/Chicago"));
        assert!(cmds.contains("set system ntp server pool.ntp.org"));
    }

    #[test]
    fn dns_forwarder_upstream_supports_comma_and_space_lists_in_order() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("service dns-forwarder upstream 1.1.1.1,8.8.8.8"))
            .unwrap();
        store
            .set(&tok("service dns-forwarder upstream 9.9.9.9 1.1.1.1"))
            .unwrap();
        assert_eq!(
            store.candidate().service.dns_forwarder.upstream,
            vec!["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        );

        // Invalid second IP must not partially mutate state.
        assert!(
            store
                .set(&tok("service dns-forwarder upstream 4.2.2.1,not-an-ip"))
                .is_err()
        );
        assert_eq!(
            store.candidate().service.dns_forwarder.upstream,
            vec!["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        );
    }

    #[test]
    fn system_syslog_config_and_render() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("system syslog host 10.10.1.50 port 1514"))
            .unwrap();
        store
            .set(&tok("system syslog host 10.10.1.50 level warning"))
            .unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set system syslog host 10.10.1.50 port 1514"));
        assert!(cmds.contains("set system syslog host 10.10.1.50 level warning"));
    }

    #[test]
    fn service_netwatch_config_and_render() {
        let mut store = ConfigStore::default();
        store.set(&tok("service netwatch host 1.1.1.1 mode tcp")).unwrap();
        store.set(&tok("service netwatch host 1.1.1.1 port 443")).unwrap();
        store.set(&tok("service netwatch host 1.1.1.1 interval 15")).unwrap();
        store
            .set(&tok("service netwatch host 1.1.1.1 description Cloudflare HTTPS"))
            .unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service netwatch host 1.1.1.1 mode tcp"));
        assert!(cmds.contains("set service netwatch host 1.1.1.1 port 443"));
        assert!(cmds.contains("set service netwatch host 1.1.1.1 interval 15"));
        assert!(cmds.contains("set service netwatch host 1.1.1.1 description \"Cloudflare HTTPS\""));
    }

    #[test]
    fn dns_blocklist_config_and_render() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("service dns-forwarder block-domain ads.example.com"))
            .unwrap();
        store
            .set(&tok(
                "service dns-forwarder blocklist https://example.com/hosts.txt",
            ))
            .unwrap();
        store
            .set(&tok("service dns-forwarder blocklist-refresh 12"))
            .unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service dns-forwarder block-domain ads.example.com"));
        assert!(
            cmds.contains("set service dns-forwarder blocklist https://example.com/hosts.txt")
        );
        assert!(cmds.contains("set service dns-forwarder blocklist-refresh 12"));
    }

    #[test]
    fn firewall_edl_config_and_render() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("firewall zone wan interface eth0"))
            .unwrap();
        store
            .set(&tok("firewall edl spamhaus url https://www.spamhaus.org/drop/drop.txt"))
            .unwrap();
        store.set(&tok("firewall edl spamhaus refresh 12")).unwrap();
        store
            .set(&tok("firewall policy from wan to local rule 10 action drop"))
            .unwrap();
        store
            .set(&tok(
                "firewall policy from wan to local rule 10 source edl spamhaus",
            ))
            .unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set firewall edl spamhaus url https://www.spamhaus.org/drop/drop.txt"));
        assert!(cmds.contains("set firewall edl spamhaus refresh 12"));
        assert!(
            cmds.contains("set firewall policy from wan to local rule 10 source edl spamhaus")
        );

        // Unknown EDL reference must fail validation
        store
            .set(&tok(
                "firewall policy from wan to local rule 20 source edl missing_edl",
            ))
            .unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn firewall_geoip_config_and_render() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("firewall zone wan interface eth0"))
            .unwrap();
        store.set(&tok("firewall geoip block_ru country ru")).unwrap();
        store.set(&tok("firewall geoip block_ru asn 4134")).unwrap();
        store
            .set(&tok("firewall policy from wan to local rule 10 action drop"))
            .unwrap();
        store
            .set(&tok(
                "firewall policy from wan to local rule 10 source geoip block_ru",
            ))
            .unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set firewall geoip block_ru country RU"));
        assert!(cmds.contains("set firewall geoip block_ru asn AS4134"));
        assert!(
            cmds.contains("set firewall policy from wan to local rule 10 source geoip block_ru")
        );
    }

    #[test]
    fn firewall_presets_and_rate_limit_config_render() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("firewall zone wan interface eth0"))
            .unwrap();
        store
            .set(&tok("firewall syn-flood-protection enable"))
            .unwrap();
        store
            .set(&tok("firewall syn-flood-protection rate 100"))
            .unwrap();
        store
            .set(&tok("firewall syn-flood-protection burst 250"))
            .unwrap();
        store
            .set(&tok("firewall syn-flood-protection scope wan-only"))
            .unwrap();
        assert!(
            store
                .set(&tok("firewall syn-flood-protection rate 0"))
                .is_err()
        );
        assert!(
            store
                .set(&tok("firewall syn-flood-protection burst 0"))
                .is_err()
        );
        store
            .set(&tok("firewall wan-bogon-protection enable"))
            .unwrap();
        store
            .set(&tok(
                "firewall policy from wan to local rule 10 action accept",
            ))
            .unwrap();
        store
            .set(&tok("firewall policy from wan to local rule 10 limit 50/sec"))
            .unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set firewall syn-flood-protection enable"));
        assert!(cmds.contains("set firewall syn-flood-protection rate 100"));
        assert!(cmds.contains("set firewall syn-flood-protection burst 250"));
        assert!(cmds.contains("set firewall syn-flood-protection scope wan-only"));
        assert!(cmds.contains("set firewall wan-bogon-protection enable"));
        assert!(cmds.contains("set firewall policy from wan to local rule 10 limit 50"));

        let curly = render_curly(store.running());
        assert!(curly.contains("syn-flood-protection rate 100"));
        assert!(curly.contains("syn-flood-protection burst 250"));
        assert!(curly.contains("syn-flood-protection scope wan-only"));

        store
            .delete(&tok("firewall syn-flood-protection scope"))
            .unwrap();
        assert_eq!(
            store.candidate().firewall.syn_flood_scope,
            crate::schema::SynFloodScope::Global
        );
        store.delete(&tok("firewall syn-flood-protection")).unwrap();
        assert!(!store.candidate().firewall.syn_flood_protection);
        assert_eq!(
            store.candidate().firewall.syn_flood_rate,
            crate::schema::DEFAULT_SYN_FLOOD_RATE
        );
        assert_eq!(
            store.candidate().firewall.syn_flood_burst,
            crate::schema::DEFAULT_SYN_FLOOD_BURST
        );
    }

    #[test]
    fn service_ddns_config_and_render() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("service ddns cf provider cloudflare"))
            .unwrap();
        store
            .set(&tok("service ddns cf hostname gw.example.com"))
            .unwrap();
        store.set(&tok("service ddns cf token secret-tok")).unwrap();
        store.set(&tok("service ddns cf interval 120")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service ddns cf provider cloudflare"));
        assert!(cmds.contains("set service ddns cf hostname gw.example.com"));
        assert!(cmds.contains("set service ddns cf interval 120"));

        let curly = render_curly(store.running());
        assert!(curly.contains("token \"********\""));
    }

    #[test]
    fn service_netflow_config_and_render() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("service netflow collector 10.10.1.50:2055"))
            .unwrap();
        store.set(&tok("service netflow version ipfix")).unwrap();
        store.set(&tok("service netflow interval 15")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service netflow collector 10.10.1.50:2055"));
        assert!(cmds.contains("set service netflow version ipfix"));
        assert!(cmds.contains("set service netflow interval 15"));
    }

    #[test]
    fn delete_dhcp_static_mapping_field_preserves_network() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 range start 10.10.1.100"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 default-router 10.10.1.1"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 static-mapping hamtop mac 10-65-30-ED-79-48"))
            .unwrap();
        store
            .set(&tok("service dhcp-server network 10.10.1.0/24 static-mapping hamtop ip 10.10.1.199"))
            .unwrap();
        store.commit().unwrap();

        store
            .delete(&tok("service dhcp-server network 10.10.1.0/24 static-mapping hamtop mac"))
            .unwrap();
        let net = &store.candidate().service.dhcp_server.network["10.10.1.0/24"];
        assert_eq!(net.default_router.as_deref(), Some("10.10.1.1"));
        assert!(net.static_mapping["hamtop"].mac.is_none());
        assert_eq!(net.static_mapping["hamtop"].ip.as_deref(), Some("10.10.1.199"));
    }

    #[test]
    fn system_login_banner_config_and_render() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("system login banner pre-login Authorized access only.\\nAll activity logged."))
            .unwrap();
        store
            .set(&tok("system login banner motd Maintenance window Sunday 02:00 CST"))
            .unwrap();
        store
            .set(&tok("system login banner post-login Welcome to Bramble"))
            .unwrap();
        store.commit().unwrap();

        let b = &store.running().system.login.banner;
        assert_eq!(
            b.pre_login.as_deref(),
            Some("Authorized access only.\nAll activity logged.")
        );
        assert_eq!(
            b.motd.as_deref(),
            Some("Maintenance window Sunday 02:00 CST")
        );
        assert_eq!(b.post_login.as_deref(), Some("Welcome to Bramble"));

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set system login banner pre-login"));
        assert!(cmds.contains("set system login banner motd"));
        assert!(cmds.contains("set system login banner post-login"));
    }

    #[test]
    fn flowtable_offload_and_qos_cake_config_render() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("firewall flowtable-offload software"))
            .unwrap();
        store
            .set(&tok("service qos interface eth0 download 300"))
            .unwrap();
        store
            .set(&tok("service qos interface eth0 upload 50"))
            .unwrap();
        store
            .set(&tok("service qos interface eth0 overhead 18"))
            .unwrap();
        store
            .set(&tok("service qos interface eth0 ack-filter enable"))
            .unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set firewall flowtable-offload software"));
        assert!(cmds.contains("set service qos interface eth0 download 300"));
        assert!(cmds.contains("set service qos interface eth0 upload 50"));
        assert!(cmds.contains("set service qos interface eth0 overhead 18"));
        assert!(cmds.contains("set service qos interface eth0 ack-filter enable"));
    }

    #[test]
    fn bonding_lacp_and_vlan_config_render_and_validation() {
        let mut store = ConfigStore::default();
        store.set(&tok("interfaces bonding bond0 mode 802.3ad")).unwrap();
        store.set(&tok("interfaces bonding bond0 hash-policy layer3+4")).unwrap();
        store.set(&tok("interfaces bonding bond0 lacp-rate fast")).unwrap();
        store.set(&tok("interfaces bonding bond0 miimon 100")).unwrap();
        store.set(&tok("interfaces bonding bond0 mtu 9000")).unwrap();
        store.set(&tok("interfaces bonding bond0 member eth1")).unwrap();
        store.set(&tok("interfaces bonding bond0 member interface eth2")).unwrap();
        store.set(&tok("interfaces bonding bond0 vif 10 address 10.10.10.1/24")).unwrap();
        store.set(&tok("interfaces bonding bond0 vif 201 address dhcp")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set interfaces bonding bond0 mode 802.3ad"));
        assert!(cmds.contains("set interfaces bonding bond0 hash-policy layer3+4"));
        assert!(cmds.contains("set interfaces bonding bond0 lacp-rate fast"));
        assert!(cmds.contains("set interfaces bonding bond0 miimon 100"));
        assert!(cmds.contains("set interfaces bonding bond0 mtu 9000"));
        assert!(cmds.contains("set interfaces bonding bond0 member eth1"));
        assert!(cmds.contains("set interfaces bonding bond0 member eth2"));
        assert!(cmds.contains("set interfaces bonding bond0 vif 10 address 10.10.10.1/24"));
        assert!(cmds.contains("set interfaces bonding bond0 vif 201 address dhcp"));

        let curly = render_curly(store.running());
        assert!(curly.contains("bonding bond0 {"));
        assert!(curly.contains("vif 201 {"));

        // Enslaved member cannot also join a bridge or hold its own IP address.
        store.set(&tok("interfaces bridge br0 member eth1")).unwrap();
        assert!(store.commit().is_err());
        store.discard();

        store.set(&tok("interfaces ethernet eth1 address 192.168.1.1/24")).unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn bridge_and_ethernet_mtu_disable_config_render() {
        let mut store = ConfigStore::default();
        store.set(&tok("interfaces bridge br0 stp true")).unwrap();
        store.set(&tok("interfaces bridge br0 member eth3")).unwrap();
        store.set(&tok("interfaces bridge br0 member eth4")).unwrap();
        store.set(&tok("interfaces bridge br0 address 192.168.10.1/24")).unwrap();
        store.set(&tok("interfaces ethernet eth0 vif 201 address dhcp")).unwrap();
        store.set(&tok("interfaces ethernet eth0 vif 201 mtu 1500")).unwrap();
        store.set(&tok("interfaces ethernet eth5 disable")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set interfaces bridge br0 stp true"));
        assert!(cmds.contains("set interfaces bridge br0 member eth3"));
        assert!(cmds.contains("set interfaces bridge br0 member eth4"));
        assert!(cmds.contains("set interfaces bridge br0 address 192.168.10.1/24"));
        assert!(cmds.contains("set interfaces ethernet eth0 vif 201 address dhcp"));
        assert!(cmds.contains("set interfaces ethernet eth0 vif 201 mtu 1500"));
        assert!(cmds.contains("set interfaces ethernet eth5 disable"));

        store.delete(&tok("interfaces ethernet eth5 disable")).unwrap();
        store.delete(&tok("interfaces bridge br0 member eth4")).unwrap();
        store.commit().unwrap();
        assert!(!store.running().interfaces.ethernet["eth5"].disable);
        assert_eq!(store.running().interfaces.bridge["br0"].member, vec!["eth3"]);
    }

    #[test]
    fn pppoe_on_ethernet_and_vlan_config_render_and_validation() {
        let mut store = ConfigStore::default();
        store.set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 user-id fiber@isp.net")).unwrap();
        store.set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 password s3cr3t")).unwrap();
        store.set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 mtu 1492")).unwrap();
        store.set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 default-route auto")).unwrap();
        store.set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 name-server none")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set interfaces ethernet eth0 vif 201 pppoe 0 user-id \"fiber@isp.net\""));
        assert!(cmds.contains("set interfaces ethernet eth0 vif 201 pppoe 0 password s3cr3t"));
        assert!(cmds.contains("set interfaces ethernet eth0 vif 201 pppoe 0 mtu 1492"));
        assert!(cmds.contains("set interfaces ethernet eth0 vif 201 pppoe 0 name-server none"));

        let curly = render_curly(store.running());
        assert!(curly.contains("pppoe 0 {"));
        assert!(curly.contains("password \"********\""));
        assert!(!curly.contains("s3cr3t"));

        // Duplicate PPPoE unit across interfaces must fail validation.
        store.set(&tok("interfaces ethernet eth1 pppoe 0 user-id other")).unwrap();
        store.set(&tok("interfaces ethernet eth1 pppoe 0 password pw")).unwrap();
        assert!(store.commit().is_err());
        store.discard();

        // Missing password on enabled PPPoE must fail validation.
        store.set(&tok("interfaces ethernet eth1 pppoe 1 user-id onlyuser")).unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn dnat_and_hairpin_nat_config_render() {
        let mut store = ConfigStore::default();
        store.set(&tok("nat destination rule 10 inbound-interface eth0")).unwrap();
        store.set(&tok("nat destination rule 10 protocol udp")).unwrap();
        store.set(&tok("nat destination rule 10 destination address 203.0.113.5")).unwrap();
        store.set(&tok("nat destination rule 10 destination port 51820")).unwrap();
        store.set(&tok("nat destination rule 10 translation address 10.10.1.60")).unwrap();
        store.set(&tok("nat destination rule 10 translation port 51820")).unwrap();
        store.set(&tok("nat destination rule 10 hairpin true")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set nat destination rule 10 inbound-interface eth0"));
        assert!(cmds.contains("set nat destination rule 10 protocol udp"));
        assert!(cmds.contains("set nat destination rule 10 destination address 203.0.113.5"));
        assert!(cmds.contains("set nat destination rule 10 destination port 51820"));
        assert!(cmds.contains("set nat destination rule 10 translation address 10.10.1.60"));
        assert!(cmds.contains("set nat destination rule 10 hairpin true"));

        let curly = render_curly(store.running());
        assert!(curly.contains("destination {"));
        assert!(curly.contains("hairpin true"));
    }

    #[test]
    fn qos_per_host_htb_config_render_and_delete() {
        let mut store = ConfigStore::default();
        store.set(&tok("service qos interface eth1 download 500")).unwrap();
        store.set(&tok("service qos interface eth1 upload 100")).unwrap();
        store.set(&tok("service qos interface eth1 host 10.10.1.50 description NAS")).unwrap();
        store.set(&tok("service qos interface eth1 host 10.10.1.50 download 50")).unwrap();
        store.set(&tok("service qos interface eth1 host 10.10.1.50 upload 25")).unwrap();
        store.set(&tok("service qos interface eth1 host 10.10.1.50 ceil-download 100")).unwrap();
        store.set(&tok("service qos interface eth1 host 10.10.1.50 ceil-upload 40")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service qos interface eth1 host 10.10.1.50 download 50"));
        assert!(cmds.contains("set service qos interface eth1 host 10.10.1.50 upload 25"));
        assert!(cmds.contains("set service qos interface eth1 host 10.10.1.50 ceil-download 100"));
        assert!(cmds.contains("set service qos interface eth1 host 10.10.1.50 ceil-upload 40"));

        let curly = render_curly(store.running());
        assert!(curly.contains("host 10.10.1.50 {"));
        assert!(curly.contains("ceil-download 100"));

        store.delete(&tok("service qos interface eth1 host 10.10.1.50 ceil-upload")).unwrap();
        store.commit().unwrap();
        assert!(store.running().service.qos["eth1"].host["10.10.1.50"].ceil_upload_mbps.is_none());
    }

    #[test]
    fn pbr_tables_and_wan_failover_config_render_and_validation() {
        let mut store = ConfigStore::default();
        store.set(&tok("routing table 20 route 0.0.0.0/0 next-hop 192.0.2.1")).unwrap();
        store.set(&tok("routing policy rule 10 source 10.10.2.0/24")).unwrap();
        store.set(&tok("routing policy rule 10 inbound-interface eth1")).unwrap();
        store.set(&tok("routing policy rule 10 table 20")).unwrap();
        store.set(&tok("routing wan-failover enable")).unwrap();
        store.set(&tok("routing wan-failover interface eth0 next-hop 198.51.100.1")).unwrap();
        store.set(&tok("routing wan-failover interface eth0 priority 1")).unwrap();
        store.set(&tok("routing wan-failover interface eth2 next-hop 192.0.2.1")).unwrap();
        store.set(&tok("routing wan-failover interface eth2 priority 2")).unwrap();
        store.set(&tok("routing wan-failover interface eth2 probe-mode tcp")).unwrap();
        store.set(&tok("routing wan-failover interface eth2 probe-port 443")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set routing table 20 route 0.0.0.0/0 next-hop 192.0.2.1"));
        assert!(cmds.contains("set routing policy rule 10 source 10.10.2.0/24"));
        assert!(cmds.contains("set routing policy rule 10 table 20"));
        assert!(cmds.contains("set routing wan-failover enable"));
        assert!(cmds.contains("set routing wan-failover interface eth0 priority 1"));
        assert!(cmds.contains("set routing wan-failover interface eth2 probe-mode tcp"));

        // Reserved Linux table ID 254 (main) must fail validation.
        store.set(&tok("routing table 254 route 10.0.0.0/8 next-hop 192.0.2.1")).unwrap();
        assert!(store.commit().is_err());
        store.discard();

        // Policy rule without target table must fail validation.
        store.set(&tok("routing policy rule 20 source 10.10.3.0/24")).unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn vrrp_config_render_and_validation() {
        let mut store = ConfigStore::default();
        store.set(&tok("service vrrp group lan1 interface eth1")).unwrap();
        store.set(&tok("service vrrp group lan1 vrid 51")).unwrap();
        store.set(&tok("service vrrp group lan1 priority 150")).unwrap();
        store.set(&tok("service vrrp group lan1 advertise-interval 1")).unwrap();
        store.set(&tok("service vrrp group lan1 virtual-address 10.10.1.1/24")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service vrrp group lan1 interface eth1"));
        assert!(cmds.contains("set service vrrp group lan1 vrid 51"));
        assert!(cmds.contains("set service vrrp group lan1 priority 150"));
        assert!(cmds.contains("set service vrrp group lan1 virtual-address 10.10.1.1/24"));

        let curly = render_curly(store.running());
        assert!(curly.contains("vrrp {"));
        assert!(curly.contains("group lan1 {"));

        // Duplicate (interface, vrid) must fail validation.
        store.set(&tok("service vrrp group lan2 interface eth1")).unwrap();
        store.set(&tok("service vrrp group lan2 vrid 51")).unwrap();
        store.set(&tok("service vrrp group lan2 virtual-address 10.10.1.2/24")).unwrap();
        assert!(store.commit().is_err());
        store.discard();

        // DHCP server VRRP-awareness & lease sync (both global and per-network).
        store.set(&tok("service dhcp-server vrrp-group lan1")).unwrap();
        store.set(&tok("service dhcp-server sync-peer 10.10.1.3")).unwrap();
        store.set(&tok("service dhcp-server sync-port 6471")).unwrap();
        store.set(&tok("service dhcp-server network 10.10.1.0/24 vrrp-group lan1")).unwrap();
        store.set(&tok("service dhcp-server network 10.10.1.0/24 range start 10.10.1.100")).unwrap();
        store.set(&tok("service dhcp-server network 10.10.1.0/24 range stop 10.10.1.200")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service dhcp-server vrrp-group lan1"));
        assert!(cmds.contains("set service dhcp-server network 10.10.1.0/24 vrrp-group lan1"));
        assert!(cmds.contains("set service dhcp-server sync-peer 10.10.1.3"));
        assert!(cmds.contains("set service dhcp-server sync-port 6471"));

        // Unknown per-network vrrp-group must fail validation.
        store.set(&tok("service dhcp-server network 10.10.1.0/24 vrrp-group nonexistent")).unwrap();
        assert!(store.commit().is_err());
        store.discard();

        // Unknown global vrrp-group must fail validation.
        store.set(&tok("service dhcp-server vrrp-group nonexistent")).unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn wireguard_config_and_render() {
        let mut store = ConfigStore::default();
        store.set(&tok("interfaces wireguard wg0 description Site-to-Site")).unwrap();
        store.set(&tok("interfaces wireguard wg0 address 10.20.0.1/24")).unwrap();
        store.set(&tok("interfaces wireguard wg0 listen-port 51820")).unwrap();
        store.set(&tok("interfaces wireguard wg0 private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")).unwrap();
        store.set(&tok("interfaces wireguard wg0 mtu 1420")).unwrap();
        store.set(&tok("interfaces wireguard wg0 peer remote public-key BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")).unwrap();
        store.set(&tok("interfaces wireguard wg0 peer remote preshared-key CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=")).unwrap();
        store.set(&tok("interfaces wireguard wg0 peer remote endpoint 203.0.113.10:51820")).unwrap();
        store.set(&tok("interfaces wireguard wg0 peer remote persistent-keepalive 25")).unwrap();
        store.set(&tok("interfaces wireguard wg0 peer remote allowed-ips 10.20.0.2/32")).unwrap();
        store.set(&tok("interfaces wireguard wg0 peer remote allowed-ips 192.168.50.0/24")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set interfaces wireguard wg0 address 10.20.0.1/24"));
        assert!(cmds.contains("set interfaces wireguard wg0 listen-port 51820"));
        assert!(cmds.contains("set interfaces wireguard wg0 mtu 1420"));
        assert!(cmds.contains("set interfaces wireguard wg0 peer remote persistent-keepalive 25"));
        assert!(cmds.contains("set interfaces wireguard wg0 peer remote allowed-ips 192.168.50.0/24"));

        let curly = render_curly(store.running());
        assert!(curly.contains("private-key <redacted>"));
        assert!(curly.contains("preshared-key <redacted>"));
        assert!(curly.contains("persistent-keepalive 25"));

        // Invalid MTU must fail validation.
        assert!(store.set(&tok("interfaces wireguard wg0 mtu 32")).is_err());

        // Scoped delete of peer persistent-keepalive and disable flag.
        store.set(&tok("interfaces wireguard wg0 disable")).unwrap();
        store.delete(&tok("interfaces wireguard wg0 peer remote persistent-keepalive")).unwrap();
        store.commit().unwrap();
        let wg = &store.running().interfaces.wireguard["wg0"];
        assert!(wg.disable);
        assert!(wg.peer["remote"].persistent_keepalive.is_none());
    }

    #[test]
    fn vpn_ipsec_config_render_and_validation() {
        let mut store = ConfigStore::default();
        store.set(&tok("vpn ipsec ike-group IKE1 key-exchange ikev2")).unwrap();
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 1 encryption aes256")).unwrap();
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 1 hash sha256")).unwrap();
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 1 dh-group 19")).unwrap();
        store.set(&tok("vpn ipsec esp-group ESP1 proposal 1 encryption aes256gcm16")).unwrap();
        store.set(&tok("vpn ipsec site-to-site peer 198.51.100.2 local-address 192.0.2.1")).unwrap();
        store.set(&tok("vpn ipsec site-to-site peer 198.51.100.2 ike-group IKE1")).unwrap();
        store.set(&tok("vpn ipsec site-to-site peer 198.51.100.2 default-esp-group ESP1")).unwrap();
        store.set(&tok("vpn ipsec site-to-site peer 198.51.100.2 authentication pre-shared-secret mysecret")).unwrap();
        store.set(&tok("vpn ipsec site-to-site peer 198.51.100.2 tunnel 1 local prefix 10.10.1.0/24")).unwrap();
        store.set(&tok("vpn ipsec site-to-site peer 198.51.100.2 tunnel 1 remote prefix 10.20.1.0/24")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set vpn ipsec ike-group IKE1 key-exchange ikev2"));
        assert!(cmds.contains("set vpn ipsec esp-group ESP1 proposal 1 encryption aes256gcm16"));
        assert!(cmds.contains("set vpn ipsec site-to-site peer 198.51.100.2 tunnel 1 local prefix 10.10.1.0/24"));

        let curly = render_curly(store.running());
        assert!(curly.contains("pre-shared-secret \"********\""));

        // Unknown ike-group must fail validation.
        store.set(&tok("vpn ipsec site-to-site peer 198.51.100.2 ike-group MISSING")).unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn snmp_and_metrics_config_render_and_validation() {
        let mut store = ConfigStore::default();
        store.set(&tok("service snmp community public authorization ro")).unwrap();
        store.set(&tok("service snmp community public network 10.10.1.0/24")).unwrap();
        store.set(&tok("service snmp contact noc@example.com")).unwrap();
        store.set(&tok("service snmp v3 user monitor auth type sha256")).unwrap();
        store.set(&tok("service snmp v3 user monitor auth plaintext-key myauthsecret")).unwrap();
        store.set(&tok("service snmp v3 user monitor privacy type aes128")).unwrap();
        store.set(&tok("service snmp v3 user monitor privacy plaintext-key myprivsecret")).unwrap();
        store.set(&tok("service metrics enable true")).unwrap();
        store.set(&tok("service metrics port 9101")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service snmp community <redacted> authorization ro"));
        assert!(cmds.contains("set service snmp community <redacted> network 10.10.1.0/24"));
        assert!(!cmds.contains("community public"));
        assert!(cmds.contains("set service snmp v3 user monitor auth type sha256"));
        assert!(cmds.contains("set service metrics enable true"));
        assert!(cmds.contains("set service metrics port 9101"));

        let curly = render_curly(store.running());
        assert!(curly.contains("plaintext-key \"********\""));

        // Short SNMPv3 auth password must fail validation.
        store.set(&tok("service snmp v3 user monitor auth plaintext-key short")).unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn mdns_and_ssdp_reflector_config_and_render() {
        let mut store = ConfigStore::default();
        store.set(&tok("service mdns repeater interface eth1")).unwrap();
        store.set(&tok("service mdns repeater interface eth1.10")).unwrap();
        store.set(&tok("service ssdp-relay interface eth1")).unwrap();
        store.set(&tok("service ssdp-relay interface eth1.10")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service mdns repeater interface eth1"));
        assert!(cmds.contains("set service mdns repeater interface eth1.10"));
        assert!(cmds.contains("set service ssdp-relay interface eth1"));
        assert!(cmds.contains("set service ssdp-relay interface eth1.10"));

        let curly = render_curly(store.running());
        assert!(curly.contains("mdns {"));
        assert!(curly.contains("ssdp-relay {"));
    }

    #[test]
    fn dynamic_routing_ecmp_and_ipv6_config_render() {
        let mut store = ConfigStore::default();
        store.set(&tok("routing bgp 65001 router-id 10.0.0.1")).unwrap();
        store.set(&tok("routing bgp 65001 network 10.10.1.0/24")).unwrap();
        store.set(&tok("routing bgp 65001 neighbor 192.0.2.2 remote-as 65002")).unwrap();
        store.set(&tok("routing ospf router-id 10.0.0.1")).unwrap();
        store.set(&tok("routing ospf area 0.0.0.0 network 10.10.1.0/24")).unwrap();
        store.set(&tok("routing rip network 10.10.1.0/24")).unwrap();
        store.set(&tok("routing rip passive-interface eth1")).unwrap();
        store.set(&tok("routing rip timers update 15")).unwrap();
        store.set(&tok("routing ecmp enable true")).unwrap();
        store.set(&tok("routing ecmp next-hop 192.0.2.1 weight 3")).unwrap();
        store.set(&tok("routing ecmp next-hop 198.51.100.1 weight 1")).unwrap();
        store.set(&tok("routing ipv6 ra eth1 prefix 2001:db8:1::/64")).unwrap();
        store.set(&tok("routing ipv6 ra eth1 other-config true")).unwrap();
        store.set(&tok("routing ipv6 dhcpv6-pd eth0 prefix-length 56")).unwrap();
        store.set(&tok("routing ipv6 dhcpv6-pd eth0 interface eth1 sla-id 1")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set routing bgp 65001 neighbor 192.0.2.2 remote-as 65002"));
        assert!(cmds.contains("set routing ospf area 0.0.0.0 network 10.10.1.0/24"));
        assert!(cmds.contains("set routing rip network 10.10.1.0/24"));
        assert!(cmds.contains("set routing rip timers update 15"));
        assert!(cmds.contains("set routing ecmp next-hop 192.0.2.1 weight 3"));
        assert!(cmds.contains("set routing ipv6 ra eth1 prefix 2001:db8:1::/64"));
        assert!(cmds.contains("set routing ipv6 dhcpv6-pd eth0 prefix-length 56"));

        let curly = render_curly(store.running());
        assert!(curly.contains("bgp 65001 {"));
        assert!(curly.contains("ecmp {"));
        assert!(curly.contains("dhcpv6-pd eth0 {"));

        // Invalid DHCPv6-PD prefix-length must fail validation.
        store.set(&tok("routing ipv6 dhcpv6-pd eth0 prefix-length 32")).unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn service_api_config_and_render() {
        let mut store = ConfigStore::default();
        store.set(&tok("service api enable true")).unwrap();
        store.set(&tok("service api listen-address 10.10.1.1")).unwrap();
        store.set(&tok("service api port 8443")).unwrap();
        store.set(&tok("service api cors-allow-origin *")).unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service api enable true"));
        assert!(cmds.contains("set service api listen-address 10.10.1.1"));
        assert!(cmds.contains("set service api port 8443"));
        assert!(cmds.contains("set service api cors-allow-origin \"*\""));

        let curly = render_curly(store.running());
        assert!(curly.contains("api {"));
        assert!(curly.contains("port 8443"));
    }

    /// Every credential the schema stores must be gone from `Config::redacted()`, because that is
    /// what the REST API serializes and what `show configuration commands` renders.
    #[test]
    fn redacted_config_drops_every_stored_credential() {
        let mut store = ConfigStore::default();
        store.set(&tok("system login user admin password secret-pass")).unwrap();
        store.set(&tok("interfaces ethernet eth0 pppoe 0 user-id fiber@isp.net")).unwrap();
        store.set(&tok("interfaces ethernet eth0 pppoe 0 password pppoe-s3cr3t")).unwrap();
        store.set(&tok("interfaces ethernet eth1 vif 201 pppoe 1 user-id other@isp.net")).unwrap();
        store.set(&tok("interfaces ethernet eth1 vif 201 pppoe 1 password vlan-s3cr3t")).unwrap();
        store
            .set(&tok(
                "interfaces wireguard wg0 private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ))
            .unwrap();
        store
            .set(&tok(
                "interfaces wireguard wg0 peer remote preshared-key CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
            ))
            .unwrap();
        store.set(&tok("service ddns cf token ddns-s3cr3t")).unwrap();
        store.set(&tok("service snmp community snmp-s3cr3t authorization ro")).unwrap();
        store
            .set(&tok(
                "vpn ipsec site-to-site peer 198.51.100.2 authentication pre-shared-secret ipsec-s3cr3t",
            ))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 neighbor 192.0.2.2 password bgp-md5-s3cr3t"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 neighbor 2001:db8::2 tcp-ao-key bgp-ao-s3cr3t"))
            .unwrap();

        let redacted = store.candidate().redacted();
        let json = render_json(&redacted).expect("serialize redacted config");
        for secret in [
            "secret-pass",
            "pppoe-s3cr3t",
            "vlan-s3cr3t",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
            "ddns-s3cr3t",
            "snmp-s3cr3t",
            "ipsec-s3cr3t",
            "bgp-md5-s3cr3t",
            "bgp-ao-s3cr3t",
        ] {
            assert!(!json.contains(secret), "redacted config still contains {secret}");
        }

        // Non-secret neighbours survive, and an unset secret stays unset.
        assert!(json.contains("fiber@isp.net"));
        assert!(json.contains("other@isp.net"));
        assert!(
            redacted.system.login.user["admin"].encrypted_password.as_deref() == Some(REDACTED)
        );
        assert!(store.candidate().system.login.user["admin"].encrypted_password.as_deref() != Some(REDACTED));
    }

    #[test]
    fn bgp_milestone13_rfc_upgrades_config_and_validation() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("routing bgp 65001 router-id 10.0.0.1"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 graceful-restart true"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 graceful-restart-time 180"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 neighbor fe80::2 remote-as 65002"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 neighbor fe80::2 interface eth1"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 neighbor fe80::2 extended-nexthop true"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 neighbor fe80::2 tcp-ao-key ao-secret"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 neighbor fe80::2 tcp-ao-send-id 3"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 neighbor fe80::2 tcp-ao-recv-id 4"))
            .unwrap();
        store
            .set(&tok("routing bgp 65001 neighbor fe80::2 tcp-ao-alg aes-128-cmac"))
            .unwrap();
        store.commit().unwrap();

        let curly = render_curly(store.running());
        assert!(curly.contains("graceful-restart"));
        assert!(curly.contains("graceful-restart-time 180"));
        assert!(curly.contains("extended-nexthop"));
        assert!(curly.contains("interface eth1"));
        assert!(curly.contains("tcp-ao-key \"********\""));
        assert!(!curly.contains("ao-secret"));
        assert!(curly.contains("tcp-ao-alg aes-128-cmac"));

        // Mutual exclusion: cannot set both TCP MD5 password and TCP-AO key on the same peer.
        store
            .set(&tok("routing bgp 65001 neighbor fe80::2 password md5-conflict"))
            .unwrap();
        assert!(store.commit().is_err());
    }

    #[test]
    fn ipv6_pbr_config_validates_and_rejects_mixed_family() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("routing table 60 route ::/0 next-hop 2001:db8:2::1"))
            .unwrap();
        store
            .set(&tok("routing policy rule 10 source 2001:db8:10::/48"))
            .unwrap();
        store
            .set(&tok("routing policy rule 10 table 60"))
            .unwrap();
        store.commit().unwrap();

        store
            .set(&tok("routing policy rule 10 destination 10.0.0.0/8"))
            .unwrap();
        assert!(store.commit().is_err());
    }

    /// A changed credential must still show up as a diff line, with the value removed.
    #[test]
    fn diff_reports_credential_changes_without_printing_them() {
        let mut store = ConfigStore::default();
        // The default provider is `generic`, which requires a `url`; give the entry a provider
        // whose required fields this test actually sets, so the commit reaches the diff.
        store.set(&tok("service ddns cf provider cloudflare")).unwrap();
        store.set(&tok("service ddns cf hostname gw.example.com")).unwrap();
        store.set(&tok("service ddns cf token first-token")).unwrap();
        store.commit().unwrap();
        store.set(&tok("service ddns cf token second-token")).unwrap();

        let diff = store.compare();
        assert!(!diff.contains("first-token"));
        assert!(!diff.contains("second-token"));
        assert!(diff.contains("- set service ddns cf token \"<redacted>\""));
        assert!(diff.contains("+ set service ddns cf token \"<redacted>\""));
    }

    #[test]
    fn user_levels_round_trip_and_keep_an_admin() {
        let mut store = ConfigStore::default();
        store.set(&tok("system login user admin password pw1")).unwrap();
        store.set(&tok("system login user noc password pw2")).unwrap();
        store.set(&tok("system login user noc level operator")).unwrap();
        store.set(&tok("system login user viewer password pw3")).unwrap();
        store.set(&tok("system login user viewer level read-only")).unwrap();
        store.commit().unwrap();

        let users = &store.running().system.login.user;
        // An account created without a level keeps the pre-levels behaviour: full control.
        assert_eq!(users["admin"].level, UserLevel::Admin);
        assert_eq!(users["noc"].level, UserLevel::Operator);
        assert_eq!(users["viewer"].level, UserLevel::ReadOnly);

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set system login user noc level operator"));
        assert!(cmds.contains("set system login user viewer level read-only"));
        let curly = render_curly(store.running());
        assert!(curly.contains("level operator"));

        // `delete ... level` restores the default rather than leaving an invalid state.
        store.delete(&tok("system login user noc level")).unwrap();
        assert_eq!(store.candidate().system.login.user["noc"].level, UserLevel::Admin);

        assert!(UserLevel::Admin.allows(UserLevel::Operator));
        assert!(UserLevel::Operator.allows(UserLevel::ReadOnly));
        assert!(!UserLevel::Operator.allows(UserLevel::Admin));
        assert!(!UserLevel::ReadOnly.allows(UserLevel::Operator));
        assert!(UserLevel::parse("nonsense").is_err());
    }

    /// Demoting the last admin would make configuration mode unreachable, so the commit must fail.
    #[test]
    fn commit_rejects_a_config_with_no_admin_user() {
        let mut store = ConfigStore::default();
        store.set(&tok("system login user admin password pw1")).unwrap();
        store.commit().unwrap();

        store.set(&tok("system login user admin level read-only")).unwrap();
        let err = store.commit().expect_err("demoting the only admin must be refused");
        assert!(format!("{err}").contains("level admin"));
    }

    #[test]
    fn show_commands_redacts_but_keeps_structure() {
        let mut store = ConfigStore::default();
        store.set(&tok("interfaces ethernet eth0 pppoe 0 user-id fiber@isp.net")).unwrap();
        store.set(&tok("interfaces ethernet eth0 pppoe 0 password s3cr3t")).unwrap();
        store.commit().unwrap();

        let shown = store.show_running_commands();
        assert!(!shown.contains("s3cr3t"));
        assert!(shown.contains("set interfaces ethernet eth0 pppoe 0 password \"<redacted>\""));
        assert!(shown.contains("set interfaces ethernet eth0 pppoe 0 user-id \"fiber@isp.net\""));
    }

    /// Build the smallest configuration in which a firewall rule can reference a group.
    fn store_with_zones() -> ConfigStore {
        let mut store = ConfigStore::default();
        store.set(&tok("firewall zone wan interface eth0")).unwrap();
        store.set(&tok("firewall zone lan interface eth1")).unwrap();
        store
    }

    #[test]
    fn firewall_groups_commit_and_render() {
        let mut store = store_with_zones();
        store.set(&tok("firewall group address-group servers address 10.10.1.10/32")).unwrap();
        store.set(&tok("firewall group address-group servers address 10.10.1.11/32")).unwrap();
        store.set(&tok("firewall group port-group web port 80")).unwrap();
        store.set(&tok("firewall group port-group web port 443")).unwrap();
        store
            .set(&tok("firewall policy from lan to wan rule 10 action accept"))
            .unwrap();
        store
            .set(&tok("firewall policy from lan to wan rule 10 protocol tcp"))
            .unwrap();
        store
            .set(&tok("firewall policy from lan to wan rule 10 destination address @servers"))
            .unwrap();
        store
            .set(&tok("firewall policy from lan to wan rule 10 destination port @web"))
            .unwrap();
        store.commit().unwrap();

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set firewall group address-group servers address 10.10.1.10/32"));
        assert!(cmds.contains("set firewall group port-group web port 443"));
        // `@` is outside the unquoted character set, so a group reference renders quoted.
        assert!(
            cmds.contains(
                "set firewall policy from lan to wan rule 10 destination address \"@servers\""
            )
        );

        let curly = render_curly(store.running());
        assert!(curly.contains("address-group servers {"));
        assert!(curly.contains("port-group web {"));
    }

    /// A rule pointing at a group that does not exist used to commit and then fail in the
    /// dataplane with `invalid CIDR \`@servers\``, leaving the rule silently absent.
    #[test]
    fn commit_rejects_a_reference_to_an_undefined_firewall_group() {
        let mut store = store_with_zones();
        store
            .set(&tok("firewall policy from lan to wan rule 10 action accept"))
            .unwrap();
        store
            .set(&tok("firewall policy from lan to wan rule 10 destination address @servers"))
            .unwrap();
        let err = store.commit().expect_err("undefined group must be refused");
        assert!(format!("{err}").contains("servers"));
    }

    #[test]
    fn commit_rejects_an_empty_or_nested_firewall_group() {
        let mut store = store_with_zones();
        store
            .set(&tok("firewall group address-group outer address @inner"))
            .unwrap();
        store
            .set(&tok("firewall group address-group inner address 10.0.0.1/32"))
            .unwrap();
        assert!(
            store.commit().is_err(),
            "a group whose member is another group must be refused"
        );
    }

    /// Each of these was accepted, stored, rendered back, and then ignored by the code meant to
    /// act on it. Refusing the commit is what makes `show configuration` true again.
    #[test]
    fn commit_rejects_ipsec_settings_that_are_not_implemented() {
        let base = |store: &mut ConfigStore| {
            store.set(&tok("vpn ipsec ike-group IKE1 proposal 1 encryption aes256")).unwrap();
            store.set(&tok("vpn ipsec esp-group ESP1 proposal 1 encryption aes256")).unwrap();
        };

        // Group 14 was proposed on the wire while the key exchange always computed P-256.
        let mut store = ConfigStore::default();
        base(&mut store);
        assert!(
            store.set(&tok("vpn ipsec ike-group IKE1 proposal 1 dh-group 14")).is_err(),
            "dh-group 14 must be refused at set time"
        );

        // IKEv1 was stored and reported by `show vpn ipsec` while the daemon spoke IKEv2.
        let mut store = ConfigStore::default();
        base(&mut store);
        assert!(
            store.set(&tok("vpn ipsec ike-group IKE1 key-exchange ikev1")).is_err(),
            "ikev1 must be refused at set time"
        );

        // PFS dh-group19, dh-group20, dh-group31, and enable are accepted; dh-group14 is refused.
        let mut store = ConfigStore::default();
        base(&mut store);
        store.set(&tok("vpn ipsec esp-group ESP1 pfs dh-group19")).unwrap();
        store.set(&tok("vpn ipsec esp-group ESP1 pfs dh-group20")).unwrap();
        store.set(&tok("vpn ipsec esp-group ESP1 pfs dh-group31")).unwrap();
        assert!(
            store.set(&tok("vpn ipsec esp-group ESP1 pfs dh-group14")).is_err(),
            "dh-group14 PFS must still be refused"
        );

        // Multiple IKE proposals (with DH 19, 20, or 31) are accepted and negotiated in order.
        let mut store = ConfigStore::default();
        base(&mut store);
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 2 encryption aes128")).unwrap();
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 2 dh-group 20")).unwrap();
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 3 dh-group 31")).unwrap();
        assert!(store.commit().is_ok(), "multiple proposals with DH 19/20/31 must be accepted");
    }

    /// The defaults have to describe what the box does, or every config that leaves them alone
    /// is a config that lies.
    #[test]
    fn ipsec_defaults_describe_the_implementation() {
        let mut store = ConfigStore::default();
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 1 encryption aes256")).unwrap();
        store.set(&tok("vpn ipsec esp-group ESP1 proposal 1 encryption aes256")).unwrap();
        store.commit().expect("stock defaults must commit");

        let cfg = store.running();
        assert_eq!(cfg.vpn.ipsec.ike_group["IKE1"].proposal[&1].dh_group, 19);
        assert_eq!(cfg.vpn.ipsec.esp_group["ESP1"].pfs, "disable");
    }

    /// `render_curly` emitted the BFD, prefix-list and route-map blocks four times: the correct
    /// copy under `routing`, plus strays glued to the closing brace of `firewall`, `service` and
    /// `vpn`. `show configuration` was therefore not a document the parser would accept back.
    #[test]
    fn routing_policy_blocks_render_exactly_once() {
        let mut store = ConfigStore::default();
        // The three objects that were duplicated.
        store.set(&tok("routing bfd peer 192.0.2.10 min-tx 200")).unwrap();
        store.set(&tok("routing prefix-list PL1 rule 10 action permit")).unwrap();
        store.set(&tok("routing prefix-list PL1 rule 10 prefix 10.10.0.0/16")).unwrap();
        store.set(&tok("routing route-map RM1 rule 10 action permit")).unwrap();
        store.set(&tok("routing route-map RM1 rule 10 match prefix-list PL1")).unwrap();
        // The three sections whose closing brace carried a stray copy. Each has to be non-empty
        // or its block never renders and the duplication hides.
        store.set(&tok("interfaces ethernet eth0 address dhcp")).unwrap();
        store.set(&tok("firewall zone wan interface eth0")).unwrap();
        store.set(&tok("service snmp community public authorization ro")).unwrap();
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 1 encryption aes256")).unwrap();
        store.commit().expect("config must commit");

        let curly = render_curly(store.running());
        let openers = ["    bfd {", "    prefix-list PL1 {", "    route-map RM1 {"];
        for opener in openers {
            let n = curly.lines().filter(|l| l.trim_end() == opener).count();
            assert_eq!(n, 1, "`{opener}` must render once, rendered {n} times:\n{curly}");
        }

        // The surviving copy has to sit inside `routing { }`, not trail another section.
        let lines: Vec<&str> = curly.lines().collect();
        let open = lines.iter().position(|l| *l == "routing {").expect("routing section");
        let close = open
            + lines[open..].iter().position(|l| *l == "}").expect("routing section close");
        for opener in openers {
            let at = lines.iter().position(|l| l.trim_end() == opener).unwrap();
            assert!(
                at > open && at < close,
                "`{opener}` rendered outside `routing {{ }}` (line {at}, section {open}..{close})"
            );
        }

        // The section gate has to know about them too, or a config carrying nothing else under
        // `routing` renders no block at all and the objects disappear from `show configuration`.
        let mut bare = ConfigStore::default();
        bare.set(&tok("routing bfd peer 192.0.2.10 min-tx 200")).unwrap();
        bare.commit().expect("a bfd-only config must commit");
        let bare = render_curly(bare.running());
        let lines: Vec<&str> = bare.lines().collect();
        let open = lines.iter().position(|l| *l == "routing {");
        assert_eq!(
            open.map(|i| lines.get(i + 1).copied()),
            Some(Some("    bfd {")),
            "a BFD peer on its own must still open a routing section, got:\n{bare}"
        );
    }
    /// The receiver injected whatever arrived on the port straight into the kernel conntrack
    /// table, from any source. A forged ESTABLISHED entry walks through a stateful policy, so
    /// enabling sync without a shared secret must not be a configuration the box will accept.
    #[test]
    fn conntrack_sync_will_not_commit_without_a_secret() {
        let mut store = ConfigStore::default();
        store.set(&tok("service conntrack-sync enable true")).unwrap();
        store.set(&tok("service conntrack-sync peer-address 10.10.99.2")).unwrap();
        let err = store.commit().expect_err("unauthenticated sync must be refused");
        assert!(
            format!("{err}").contains("secret"),
            "the error must name what is missing, got: {err}"
        );

        // A secret short enough to brute-force is not a secret.
        assert!(
            store.set(&tok("service conntrack-sync secret tooshort")).is_err(),
            "a secret under 16 characters must be refused"
        );

        store
            .set(&tok("service conntrack-sync secret correct-horse-battery-staple"))
            .unwrap();
        store.commit().expect("an authenticated config must commit");

        // ...and the peer it accepts batches from has to be pinned, or the source check in the
        // receiver has nothing to compare against.
        let mut no_peer = ConfigStore::default();
        no_peer.set(&tok("service conntrack-sync enable true")).unwrap();
        no_peer
            .set(&tok("service conntrack-sync secret correct-horse-battery-staple"))
            .unwrap();
        let err = no_peer.commit().expect_err("sync without a peer must be refused");
        assert!(format!("{err}").contains("peer-address"), "got: {err}");
    }

    /// `show configuration` is pasted into tickets and chat. The secret must never be in it,
    /// while `show configuration commands` stays a faithful backup.
    #[test]
    fn conntrack_sync_secret_is_redacted_in_curly_output() {
        let mut store = ConfigStore::default();
        store.set(&tok("service conntrack-sync enable true")).unwrap();
        store.set(&tok("service conntrack-sync peer-address 10.10.99.2")).unwrap();
        store
            .set(&tok("service conntrack-sync secret correct-horse-battery-staple"))
            .unwrap();
        store.commit().unwrap();

        let curly = render_curly(store.running());
        assert!(curly.contains("secret \"********\""), "got:\n{curly}");
        assert!(
            !curly.contains("correct-horse-battery-staple"),
            "the real secret leaked into curly output:\n{curly}"
        );

        let cmds = render_commands(store.running());
        assert!(
            cmds.contains("set service conntrack-sync secret correct-horse-battery-staple"),
            "commands output must round-trip the real value:\n{cmds}"
        );
    }
    /// `tunnel <n> esp-group` was accepted, stored, rendered and tab-completed, and then
    /// ignored: `ipsec.rs` resolves one ESP group per *peer* from `default-esp-group` before
    /// it ever reaches the tunnel loop, because all of a peer's tunnels ride one CHILD_SA.
    /// Refusing the commit is what makes `show configuration` true again.
    #[test]
    fn commit_rejects_a_per_tunnel_esp_group_override() {
        let mut store = ConfigStore::default();
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 1 encryption aes256")).unwrap();
        store.set(&tok("vpn ipsec esp-group ESP1 proposal 1 encryption aes256")).unwrap();
        store.set(&tok("vpn ipsec esp-group ESP2 proposal 1 encryption aes128")).unwrap();
        let base = "vpn ipsec site-to-site peer 198.51.100.2";
        store.set(&tok(&format!("{base} ike-group IKE1"))).unwrap();
        store.set(&tok(&format!("{base} default-esp-group ESP1"))).unwrap();
        store.set(&tok(&format!("{base} tunnel 1 local prefix 10.10.1.0/24"))).unwrap();
        store.set(&tok(&format!("{base} tunnel 1 remote prefix 10.20.1.0/24"))).unwrap();
        store.commit().expect("a peer without the override must commit");

        store.set(&tok(&format!("{base} tunnel 1 esp-group ESP2"))).unwrap();
        let err = store.commit().expect_err("the override must be refused");
        let msg = format!("{err}");
        assert!(msg.contains("esp-group"), "got: {msg}");
        assert!(
            msg.contains("default-esp-group"),
            "the error must point at what to use instead, got: {msg}"
        );
    }

    /// A peer may protect several subnet pairs. All of them have to survive a round trip, and
    /// the commit must not object: only the per-tunnel *cipher* override is refused.
    #[test]
    fn a_peer_with_several_tunnels_commits_and_round_trips() {
        let mut store = ConfigStore::default();
        store.set(&tok("vpn ipsec ike-group IKE1 proposal 1 encryption aes256")).unwrap();
        store.set(&tok("vpn ipsec esp-group ESP1 proposal 1 encryption aes256")).unwrap();
        let base = "vpn ipsec site-to-site peer 198.51.100.2";
        store.set(&tok(&format!("{base} ike-group IKE1"))).unwrap();
        store.set(&tok(&format!("{base} default-esp-group ESP1"))).unwrap();
        for (n, (l, r)) in [("10.10.1.0/24", "10.20.1.0/24"), ("10.10.2.0/24", "10.20.2.0/24")]
            .iter()
            .enumerate()
        {
            let id = n + 1;
            store.set(&tok(&format!("{base} tunnel {id} local prefix {l}"))).unwrap();
            store.set(&tok(&format!("{base} tunnel {id} remote prefix {r}"))).unwrap();
        }
        store.commit().expect("a multi-tunnel peer must commit");

        let peer = &store.running().vpn.ipsec.site_to_site.peer["198.51.100.2"];
        assert_eq!(peer.tunnel.len(), 2);
        assert_eq!(peer.tunnel[&2].local_prefix.as_deref(), Some("10.10.2.0/24"));

        let cmds = render_commands(store.running());
        assert!(cmds.contains(&format!("set {base} tunnel 2 remote prefix 10.20.2.0/24")));
    }

    #[test]
    fn firewall_port_knocking_set_validate_render_and_delete() {
        let mut store = ConfigStore::default();
        store.set(&tok("firewall zone wan interface eth0")).unwrap();
        store.set(&tok("firewall port-knocking ssh-knock sequence 7000")).unwrap();
        store.set(&tok("firewall port-knocking ssh-knock sequence 8000/udp")).unwrap();
        store.set(&tok("firewall port-knocking ssh-knock close-sequence 9000/tcp")).unwrap();
        store.set(&tok("firewall port-knocking ssh-knock sequence-timeout 20")).unwrap();
        store.set(&tok("firewall port-knocking ssh-knock open-duration 120")).unwrap();
        store.set(&tok("firewall port-knocking ssh-knock interface eth0")).unwrap();
        store.set(&tok("firewall port-knocking ssh-knock description SSH knock")).unwrap();
        store.set(&tok("firewall policy from wan to local rule 10 action accept")).unwrap();
        store.set(&tok("firewall policy from wan to local rule 10 protocol tcp")).unwrap();
        store.set(&tok("firewall policy from wan to local rule 10 destination port 22")).unwrap();
        store.set(&tok("firewall policy from wan to local rule 10 source port-knock ssh-knock")).unwrap();
        store.commit().expect("port-knocking config should commit");

        let pk = &store.running().firewall.port_knocking["ssh-knock"];
        assert_eq!(pk.sequence, vec!["7000/tcp", "8000/udp"]);
        assert_eq!(pk.close_sequence, vec!["9000/tcp"]);
        assert_eq!(pk.sequence_timeout, 20);
        assert_eq!(pk.open_duration, 120);
        assert_eq!(pk.interface.as_deref(), Some("eth0"));
        assert_eq!(pk.description.as_deref(), Some("SSH knock"));

        let curly = render_curly(store.running());
        assert!(curly.contains("port-knocking ssh-knock {"));
        assert!(curly.contains("port-knock ssh-knock"));

        let cmds = render_commands(store.running());
        assert!(cmds.contains("set firewall port-knocking ssh-knock sequence 7000/tcp"));
        assert!(cmds.contains("set firewall port-knocking ssh-knock sequence 8000/udp"));
        assert!(cmds.contains("set firewall policy from wan to local rule 10 source port-knock ssh-knock"));

        // Unknown port-knock profile referenced in a rule must fail validation.
        store.set(&tok("firewall policy from wan to local rule 20 action accept")).unwrap();
        store.set(&tok("firewall policy from wan to local rule 20 source port-knock missing")).unwrap();
        assert!(store.commit().is_err());

        // Delete rule 20 and delete port-knocking profile cleanly.
        store.delete(&tok("firewall policy from wan to local rule 20")).unwrap();
        store.delete(&tok("firewall policy from wan to local rule 10 source port-knock")).unwrap();
        store.delete(&tok("firewall port-knocking ssh-knock")).unwrap();
        store.commit().expect("clean delete must commit");
        assert!(store.running().firewall.port_knocking.is_empty());
    }

    #[test]
    fn deleting_zone_and_its_policies_prunes_empty_policy_map_and_commits() {
        let mut store = ConfigStore::default();
        store.set(&tok("firewall zone iot interface eth1.10")).unwrap();
        store.set(&tok("firewall zone lan interface eth1")).unwrap();
        store
            .set(&tok("firewall policy from iot to lan default-action drop"))
            .unwrap();
        store
            .set(&tok("firewall policy from lan to iot default-action drop"))
            .unwrap();
        store.commit().unwrap();

        // Deleting all policies referencing `iot` must prune the empty `iot` source map.
        store.delete(&tok("firewall policy from iot to lan")).unwrap();
        store.delete(&tok("firewall policy from lan to iot")).unwrap();
        store.delete(&tok("firewall zone iot")).unwrap();
        store
            .commit()
            .expect("zone deletion after removing its policies must commit");
        assert!(!store.running().firewall.zones.contains_key("iot"));
        assert!(!store.running().firewall.policies.contains_key("iot"));
    }

    #[test]
    fn firewall_rule_disable_enable_roundtrips_and_renders() {
        let mut store = ConfigStore::default();
        store.set(&tok("firewall zone lan interface eth1")).unwrap();
        store.set(&tok("firewall zone wan interface eth0")).unwrap();
        store
            .set(&tok("firewall policy from lan to wan rule 10 action drop"))
            .unwrap();
        store
            .set(&tok("firewall policy from lan to wan rule 10 disable"))
            .unwrap();
        store.commit().unwrap();

        let rule = &store.running().firewall.policies["lan"]["wan"].rules[&10];
        assert!(rule.disable);
        assert!(render_curly(store.running()).contains("disable"));
        assert!(
            render_commands(store.running())
                .contains("set firewall policy from lan to wan rule 10 disable")
        );

        store
            .delete(&tok("firewall policy from lan to wan rule 10 disable"))
            .unwrap();
        store.commit().unwrap();
        assert!(!store.running().firewall.policies["lan"]["wan"].rules[&10].disable);
    }

    #[test]
    fn firewall_rule_rename_and_reorder_preserve_rule_contents() {
        let mut store = ConfigStore::default();
        store.set(&tok("firewall zone lan interface eth1")).unwrap();
        store.set(&tok("firewall zone wan interface eth0")).unwrap();
        store.set(&tok("firewall policy from lan to wan rule 10 action drop")).unwrap();
        store.set(&tok("firewall policy from lan to wan rule 10 description first")).unwrap();
        store.set(&tok("firewall policy from lan to wan rule 11 action reject")).unwrap();
        store.set(&tok("firewall policy from lan to wan rule 11 description second")).unwrap();
        store.set(&tok("firewall policy from lan to wan rule 20 action accept")).unwrap();
        store.set(&tok("firewall policy from lan to wan rule 20 description third")).unwrap();

        // Rename fails on collision, succeeds to free slot.
        assert!(store.rename_firewall_rule("lan", "wan", 10, 11).is_err());
        store.rename_firewall_rule("lan", "wan", 20, 30).unwrap();
        assert_eq!(
            store.candidate().firewall.policies["lan"]["wan"].rules[&30].description.as_deref(),
            Some("third")
        );

        // Reorder [30, 10, 11] maps onto sorted slots [10, 11, 30].
        store.reorder_firewall_rules("lan", "wan", &[30, 10, 11]).unwrap();
        let rules = &store.candidate().firewall.policies["lan"]["wan"].rules;
        assert_eq!(rules[&10].description.as_deref(), Some("third"));
        assert_eq!(rules[&11].description.as_deref(), Some("first"));
        assert_eq!(rules[&30].description.as_deref(), Some("second"));
        store.commit().unwrap();
    }

    #[test]
    fn dns_forwarder_listen_interface_and_notes_roundtrip() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("service dns-forwarder listen-interface eth1 note LAN"))
            .unwrap();
        store
            .set(&tok("service dns-forwarder upstream 1.1.1.1 note Cloudflare"))
            .unwrap();
        store.commit().unwrap();

        let dns = &store.running().service.dns_forwarder;
        assert_eq!(dns.listen_interface, vec!["eth1"]);
        assert_eq!(dns.listen_note.get("eth1").map(String::as_str), Some("LAN"));
        assert_eq!(dns.upstream, vec!["1.1.1.1"]);
        assert_eq!(
            dns.upstream_note.get("1.1.1.1").map(String::as_str),
            Some("Cloudflare")
        );
        let curly = render_curly(store.running());
        assert!(curly.contains("listen-interface eth1 note LAN"));
        assert!(curly.contains("upstream 1.1.1.1 note Cloudflare"));
        let cmds = render_commands(store.running());
        assert!(cmds.contains("set service dns-forwarder listen-interface eth1 note LAN"));
        assert!(cmds.contains("set service dns-forwarder upstream 1.1.1.1 note Cloudflare"));

        store
            .delete(&tok("service dns-forwarder upstream 1.1.1.1 note"))
            .unwrap();
        store
            .delete(&tok("service dns-forwarder listen-interface eth1"))
            .unwrap();
        store.commit().unwrap();
        assert!(store.running().service.dns_forwarder.listen_interface.is_empty());
        assert!(!store.running().service.dns_forwarder.listen_note.contains_key("eth1"));
        assert!(!store.running().service.dns_forwarder.upstream_note.contains_key("1.1.1.1"));
    }
}
