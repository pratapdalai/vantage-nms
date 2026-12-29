package devconf

import (
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
)

func testMessageMasker(t *testing.T) *MessageMasker {
	t.Helper()
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMessageMasker(reg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The formats are the vendors'; the values are invented. SECRET stands for the value.
func TestCredentialsInMessagesAreMasked(t *testing.T) {
	m := testMessageMasker(t)
	for _, form := range []string{
		"User:ops  logged command:username bob secret SECRET",
		"User:ops  logged command:snmp-server community SECRET RO",
		"User:ops  logged command:snmp-server host 10.0.0.9 version 2c SECRET",
		"User:ops  logged command:tacacs-server host 10.0.0.9 key SECRET",
		"User:ops  logged command:neighbor 10.0.0.1 password SECRET",
		"User:ops  logged command:enable sec 0 SECRET",
		"User:ops  logged command:!exec: enable\nUser:ops  logged command:enable secret SECRET",
		"applet-7: snmp-server community SECRET RO",
		"snmp-server community SECRET RO",
		"update:vsh.4711:admin:configure terminal ; snmp-server community SECRET group network-operator (SUCCESS)",
		"update:10.0.0.5@pts/0:admin:configure terminal ; username bob password 0 SECRET role network-admin (SUCCESS)",
		"admin vty3 10.0.0.1 stop task_id=1 start_time=1 timezone=UTC service=shell priv-lvl=15 cmd=snmp-server community SECRET ro <cr>",
		"User 'root', command 'set snmp community SECRET authorization read-only '",
		"User 'root', command 'set system login user bob authentication plain-text-password-value SECRET '",
		"User 'root' set: [snmp community SECRET] \"read-only\" -> \"read-write\"",
		"User 'root' set: [protocols bgp group X authentication-key] \"SECRET\" -> \"SECRET\"",
		"User 'enable_15', running 'CLI' from IP 10.0.0.1, executed the 'snmp-server host inside 10.0.0.9 community SECRET' command.",
		`date=2026-12-01 logdesc="Attribute configured" user="admin" ui="ssh(10.0.0.1)" cfgpath="system.snmp.community" cfgobj="1" cfgattr="name[public->SECRET]events[cpu-high]"`,
		`logdesc="Attribute configured" cfgpath="vpn.ipsec.phase1-interface" cfgobj="b" cfgattr="psksecret[SECRET]"`,
		`SNMPD_AUTH_FAILURE: nsa_log_community: unauthorized SNMP community from 10.0.0.9 to 10.0.0.1 (SECRET)`,
		`snmpd: Received request with community string "SECRET" from 10.0.0.9`,
		`snmp: wrong community string 'SECRET' received from 10.0.0.9`,
		`Invalid community name (SECRET) from 10.0.0.9`,
		`sw9: syslog — snmp-server host 10.0.0.9 SECRET`,
		`MAJOR: sw9: syslog — snmp-server community SECRET RO`,
		`sw9: syslog — enable secret SECRET`,
		`User 'root' set: [protocols bgp group X authentication-key] <unconfigured> -> "SECRET"`,
		`User 'root' set: [system radius-server 10.0.0.9 secret] <unconfigured> -> "SECRET`,
		`cfgpath="router.bgp" cfgobj="" cfgattr="neighbor:10.0.0.1[password[SECRET]]"`,
		`%ACCOUNTING-6-CMD: admin vty3 10.0.0.1 stop task_id=1 service=shell priv-lvl=15 cmd=password SECRET <cr>`,
		`%ASA-5-111008: User 'admin' executed the 'aaa-server TAC (inside) host 10.0.0.9 SECRET' command.`,
		`SHELL/6/SHELL_CMD: -Line=vty0-IPAddr=10.0.0.1-User=admin; Command is snmp-agent community read SECRET`,
		`%ASA-5-111010: User 'enable_15', running 'CLI' from IP 10.0.0.1, executed 'snmp-server community SECRET'`,
		`%ASA-5-111010: User 'enable_15', running 'CLI' from IP 10.0.0.1, executed 'enable password SECRET'`,
		`UI_CFG_AUDIT_OTHER: User 'root' rename: [snmp community SECRET] to: [snmp community SECRET]`,
		`status=[Command OK] cmd_data=modify auth user bob password SECRET`,
		`{"user":"admin","command":"snmp-server community SECRET ro"}`,
		`User 'root', command 'set snmp community SECRET`,
		"archive failed: ftp://backup:SECRET@10.0.0.4/x-confg",
		"script finished: password=SECRET",
	} {
		// The second is a word like any other: nothing about it says what it is.
		for _, value := range []string{"Lantern88x", "coppermill"} {
			got := m.Mask(strings.ReplaceAll(form, "SECRET", value))
			if strings.Contains(got, value) {
				t.Errorf("still readable: %s", got)
			}
			if !strings.Contains(got, maskPrefix) {
				t.Errorf("nothing says something was here: %s", got)
			}
			if again := m.Mask(got); again != got {
				t.Errorf("masked twice:\n%s\n%s", got, again)
			}
		}
	}
	if got := m.Mask("Password for user bob set to Lantern88x"); strings.Contains(got, "Lantern88x") {
		t.Errorf("still readable: %s", got)
	}
}

// What is masked in a message is gone for good, so what must not be is as important.
func TestOrdinaryMessagesAreLeftAlone(t *testing.T) {
	m := testMessageMasker(t)
	for _, msg := range []string{
		"%AAA-6-AAA_ACCOUNTING_MESSAGE: update:10.1.1.5@pts/0:admin:configure terminal ; interface Ethernet1/1 ; no shutdown (SUCCESS)",
		"%AAA-6-AAA_ACCOUNTING_MESSAGE: stop:10.1.1.5@pts/0:admin:shell terminated gracefully",
		"User:ops  logged command:username api_token privilege 15",
		"%TAC+: no key configured for server 10.1.1.20",
		"%SNMP-4-NOTCONFIGURED: SNMP community not configured",
		"snmpd[3333]: 10.9.9.9 made a request with an unauthorized SNMP community from 10.9.9.9",
		"sshd: passwd=yes keyex=no",
		"login: password=incorrect for user=bob",
		"%AAA-6-AAA_ACCOUNTING_MESSAGE: update:10.0.0.5@pts/0:admin:show running-config (SUCCESS)",
		"%AAA-6-AAA_ACCOUNTING_MESSAGE: start:10.0.0.5@pts/0:admin:",
		"%AAA-6-AAA_ACCOUNTING_MESSAGE: stop:10.0.0.5@pts/0:admin:shell terminated because the ssh session closed",
		"VPN user:bob@example.com connected from 10.0.0.5",
		"login:bob@10.0.0.5 accepted",
		"session:10.0.0.5@pts/1 closed",
		"Snmp: %SNMP-4-AUTHENTICATION_FAILURE: Authentication failure for community from 10.0.0.9",
		"%SNMPD-3-ERROR: SNMP log error : PDU parse failed : Incorrect community name",
		"snmp: bad community from 10.0.0.9",
		"SNMP community name mismatch",
		"%ASA-6-113005: AAA user authentication Rejected : reason = Invalid password : server = 10.0.0.9 : user = ***** : user IP = 10.0.0.5",
		"%ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = bob",
		"%SW_VLAN-4-VTP_PASSWORD: VTP password mismatch with sw2",
		"sudo: bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls",
		"sshd[4711]: error: Could not load host key: /etc/ssh/ssh_host_dsa_key",
		"Enable password changed by admin",
		"Radius server shared secret updated by admin on 10.0.0.9",
		"RADIUS: shared secret mismatch, packet from 10.0.0.9 dropped",
		"TACACS+ key mismatch with server 10.0.0.9",
		"IKE: psk authentication failure for 10.0.0.7",
		"ike 0:HQ:12: PSK auth failed",
		"WPA2 PSK authentication failed for 00:11:22:33:44:55",
		"neighbor 10.0.0.1 password changed",
		"route 10.0.0.0/8 has community 65000:100 and community (65000:200)",
		"Configured from console by admin on vty0 (10.0.0.5)",
		"Login failed [user: admin] [Source: 10.0.0.9] [localport: 22] [Reason: Login Authentication Failed - BadPassword] at 09:14:22 UTC Mon Dec 1 2026",
		"Login Success [user: ops1] [Source: 10.0.0.9] [localport: 22] at 09:14:22 UTC Mon Dec 1 2026",
		"Authentication failure for SNMP req from host 10.0.0.9",
		"Interface GigabitEthernet1/0/3, changed state to down",
		"neighbor 10.0.0.1 Down BGP Notification sent",
		"No valid MD5 digest from 10.0.0.1(179) to 10.0.0.2(33721)",
		"SSH2 Session request from 10.0.0.9 (tty = 0) using crypto cipher 'aes256-ctr', hmac 'hmac-sha2-256' Succeeded",
		"User ops1 has exited tty session 2(10.0.0.9)",
		"Accepted publickey for root from 10.0.0.9 port 52011 ssh2: RSA SHA256:q1w2e3r4t5y6u7i8o9p0",
		"Failed password for invalid user oracle1 from 10.0.0.9 port 40022 ssh2",
		"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.0.0.9  user=root",
		"User 'admin1' (login from 'ssh') entering configuration mode",
		"User 'root', command 'show snmp community '",
		"User:ops  logged command:interface GigabitEthernet1/0/3",
		"User:ops  logged command:no shutdown",
		"User:ops  logged command:ntp server 10.0.0.1 key 1",
		"User:ops  logged command:service password-encryption",
		"Password for user ops1 was changed by admin2",
		"The SNMP community was modified by ops1",
		"Token ring adapter reset",
		`date=2026-12-01 time=09:14:22 logid="0100032001" type="event" subtype="system" level="information" vd="root" logdesc="Admin login successful" sn="1700000001" user="admin" ui="ssh(10.0.0.9)" method="ssh" srcip=10.0.0.9 dstip=10.0.0.1 action="login" status="success" reason="none" profile="super_admin" msg="Administrator admin logged in successfully from ssh(10.0.0.9)"`,
		`logdesc="Attribute configured" user="admin" cfgpath="system.interface" cfgobj="port1" cfgattr="ip[10.0.0.1 255.255.255.0->10.0.0.2 255.255.255.0]"`,
		"IKE phase-1 pre-shared key mismatch with peer 10.0.0.7",
		"%SYS-5-CONFIG_I: Configured from 10.0.0.5 by snmp",
		"GET https://10.0.0.1:8443/login?next=/home 200",
	} {
		if got := m.Mask(msg); got != msg {
			t.Errorf("altered:\n%s\n%s", msg, got)
		}
	}
	var none *MessageMasker
	if none.Mask("password=Lantern88x") != "password=Lantern88x" {
		t.Error("no masker is not the same as no change")
	}
}

func BenchmarkMessage(b *testing.B) {
	reg, err := drivers.Load("")
	if err != nil {
		b.Fatal(err)
	}
	m, err := NewMessageMasker(reg)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < b.N; i++ {
		m.Mask("Login failed [user: admin] [Source: 10.0.0.9] [localport: 22] [Reason: Login Authentication Failed] at 09:14:22 UTC Mon Dec 1 2026")
	}
}
