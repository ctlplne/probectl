// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

// serviceNames says what is usually behind a port. It names the port, not the
// traffic: anything can listen on 443.
var serviceNames = map[string]string{
	"20": "FTP data", "21": "FTP", "22": "SSH", "23": "Telnet", "25": "SMTP", "53": "DNS",
	"67": "DHCP", "68": "DHCP", "69": "TFTP", "80": "HTTP", "88": "Kerberos", "110": "POP3",
	"111": "RPC", "123": "NTP", "135": "Windows RPC", "137": "NetBIOS", "138": "NetBIOS",
	"139": "NetBIOS", "143": "IMAP", "161": "SNMP", "162": "SNMP traps", "179": "BGP",
	"389": "LDAP", "443": "HTTPS", "445": "SMB", "465": "SMTP over TLS", "500": "IPsec (IKE)",
	"514": "Syslog", "515": "Printing (LPD)", "554": "RTSP", "587": "SMTP submission", "631": "Printing (IPP)",
	"636": "LDAP over TLS", "853": "DNS over TLS", "873": "rsync", "989": "FTP over TLS", "990": "FTP over TLS",
	"993": "IMAP over TLS", "995": "POP3 over TLS", "1194": "OpenVPN", "1433": "SQL Server", "1521": "Oracle",
	"1701": "L2TP", "1723": "PPTP", "1812": "RADIUS", "1813": "RADIUS accounting", "1883": "MQTT",
	"2049": "NFS", "2055": "NetFlow", "2181": "ZooKeeper", "2375": "Docker", "2376": "Docker over TLS",
	"2379": "etcd", "2380": "etcd", "3260": "iSCSI", "3268": "LDAP global catalog", "3306": "MySQL",
	"3389": "Remote Desktop", "3478": "STUN and TURN", "4317": "OpenTelemetry (gRPC)", "4318": "OpenTelemetry (HTTP)",
	"4500": "IPsec (NAT)", "4739": "IPFIX", "4789": "VXLAN", "5004": "RTP", "5060": "SIP", "5061": "SIP over TLS",
	"5201": "iperf3", "5222": "XMPP", "5353": "Multicast DNS", "5432": "PostgreSQL", "5672": "AMQP",
	"5900": "VNC", "5985": "WinRM", "5986": "WinRM over TLS", "6343": "sFlow", "6379": "Redis",
	"6443": "Kubernetes API", "8080": "HTTP (8080)", "8443": "HTTPS (8443)", "8883": "MQTT over TLS",
	"9092": "Kafka", "9093": "Kafka over TLS", "9100": "Printing (raw)", "9200": "Elasticsearch",
	"9339": "gNMI", "9418": "Git", "10250": "Kubelet", "11211": "Memcached", "27017": "MongoDB", "51820": "WireGuard",
}

// ServiceName is the service that usually has a port, or "".
func ServiceName(port string) string { return serviceNames[port] }
