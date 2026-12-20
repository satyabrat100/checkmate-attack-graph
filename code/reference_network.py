"""Reference banking network: hosts, connections, deployed controls and cost inputs. All values are assumed by the author."""
CROWN_JEWELS = {"cbs-db": 10.0, "pay-sw": 9.0, "cust-pii": 8.0, "rpt-dw": 5.0}

HOST_CVES = {
    "vpn-gw-01":     ["CVE-2023-4966", "CVE-2019-19781"],
    "pan-fw-01":     ["CVE-2024-3400"],
    "web-portal-01": ["CVE-2017-5638", "CVE-2022-22965", "CVE-2023-44487", "CVE-2023-38545"],
    "mft-01":        ["CVE-2023-34362"],
    "mail-01":       ["CVE-2021-26855"],
    "lb-01":         ["CVE-2022-1388", "CVE-2022-3602"],
    "rdp-bastion-01": ["CVE-2019-0708"],
    "app-jboss-01":  ["CVE-2021-44228", "CVE-2024-6387"],
    "weblogic-01":   ["CVE-2020-14882", "CVE-2023-21839", "CVE-2020-2555"],
    "conf-01":       ["CVE-2023-22515", "CVE-2021-26084", "CVE-2022-42889"],
    "api-gw-01":     ["CVE-2024-6387", "CVE-2023-38545"],
    "dc-01":         ["CVE-2020-1472", "CVE-2021-42287"],
    "adcs-01":       ["CVE-2022-26923"],
    "print-01":      ["CVE-2021-34527"],
    "vcenter-01":    ["CVE-2021-21985"],
    "jump-01":       ["CVE-2023-21768", "CVE-2024-1086", "CVE-2023-4911"],
    "file-01":       ["CVE-2017-0144"],
    "ebs-01":        ["CVE-2022-21500"],
}

# Host instance counts (drives the remediation cost model).
HOST_COUNT = {
    "vpn-gw-01": 2, "pan-fw-01": 2, "web-portal-01": 6, "mft-01": 2, "mail-01": 4,
    "lb-01": 2, "rdp-bastion-01": 1, "app-jboss-01": 12, "weblogic-01": 8,
    "conf-01": 2, "api-gw-01": 4, "dc-01": 6, "adcs-01": 2, "print-01": 3,
    "vcenter-01": 2, "jump-01": 4, "file-01": 5, "ebs-01": 3,
}

# (src, dst, transition class).  Trust edges carry no CVE and use a base
# traversal probability.
EDGES = [
    ("internet", "vpn-gw-01", "remote_access"),
    ("internet", "pan-fw-01", "remote_access"),
    ("internet", "web-portal-01", "web_request"),
    ("internet", "mft-01", "web_request"),
    ("internet", "mail-01", "web_request"),
    ("internet", "lb-01", "network_service"),
    ("internet", "rdp-bastion-01", "remote_access"),
    ("vpn-gw-01", "jump-01", "priv_esc"),
    ("vpn-gw-01", "dc-01", "identity"),
    ("pan-fw-01", "jump-01", "priv_esc"),
    ("pan-fw-01", "app-jboss-01", "code_exec"),
    ("lb-01", "web-portal-01", "web_request"),
    ("lb-01", "api-gw-01", "web_request"),
    ("rdp-bastion-01", "jump-01", "priv_esc"),
    ("web-portal-01", "app-jboss-01", "code_exec"),
    ("web-portal-01", "api-gw-01", "web_request"),
    ("mft-01", "file-01", "network_service"),
    ("mft-01", "cust-pii", "data_access"),
    ("mail-01", "dc-01", "identity"),
    ("app-jboss-01", "weblogic-01", "network_service"),
    ("app-jboss-01", "conf-01", "web_request"),
    ("app-jboss-01", "dc-01", "identity"),
    ("api-gw-01", "weblogic-01", "network_service"),
    ("api-gw-01", "ebs-01", "network_service"),
    ("conf-01", "jump-01", "priv_esc"),
    ("conf-01", "dc-01", "identity"),
    ("weblogic-01", "ebs-01", "network_service"),
    ("weblogic-01", "rpt-dw", "data_access"),
    ("dc-01", "adcs-01", "identity"),
    ("dc-01", "print-01", "network_service"),
    ("dc-01", "file-01", "network_service"),
    ("dc-01", "vcenter-01", "hypervisor"),
    ("dc-01", "jump-01", "admin_pivot"),
    ("adcs-01", "jump-01", "admin_pivot"),
    ("print-01", "dc-01", "identity"),
    ("vcenter-01", "cbs-db", "hypervisor"),
    ("vcenter-01", "pay-sw", "hypervisor"),
    ("jump-01", "cbs-db", "admin_pivot"),
    ("jump-01", "pay-sw", "admin_pivot"),
    ("jump-01", "cust-pii", "admin_pivot"),
    ("file-01", "cust-pii", "data_access"),
    ("ebs-01", "cbs-db", "data_access"),
]

# Controls actually deployed against each transition (assumed values).
DEPLOYED = {
    ("internet", "vpn-gw-01"): {"MFA", "FW", "IDM"},              # note: no SESS
    ("internet", "pan-fw-01"): {"FW", "MFA", "IPS"},
    ("internet", "web-portal-01"): {"WAF", "IPS", "FW"},
    ("internet", "mft-01"): {"WAF", "FW"},
    ("internet", "mail-01"): {"WAF", "IPS", "FW"},
    ("internet", "lb-01"): {"FW", "IPS"},
    ("internet", "rdp-bastion-01"): {"FW"},                       # legacy, no MFA
    ("vpn-gw-01", "jump-01"): {"EDR_D", "HARD"},
    ("vpn-gw-01", "dc-01"): {"IDM"},
    ("pan-fw-01", "jump-01"): {"EDR_P", "EDR_D", "HARD"},
    ("pan-fw-01", "app-jboss-01"): {"EDR_D", "HARD"},
    ("lb-01", "web-portal-01"): {"WAF", "IPS"},
    ("lb-01", "api-gw-01"): {"WAF"},
    ("rdp-bastion-01", "jump-01"): {"EDR_D"},
    ("web-portal-01", "app-jboss-01"): {"EDR_D", "EDR_P", "HARD"},
    ("web-portal-01", "api-gw-01"): {"WAF", "IPS"},
    ("mft-01", "file-01"): {"SEG", "FW"},
    ("mft-01", "cust-pii"): {"DLP", "SEG"},
    ("mail-01", "dc-01"): {"IDM", "PAM"},
    ("app-jboss-01", "weblogic-01"): {"SEG", "IPS"},
    ("app-jboss-01", "conf-01"): {"WAF"},
    ("app-jboss-01", "dc-01"): {"IDM", "PAM"},
    ("api-gw-01", "weblogic-01"): {"SEG", "FW"},
    ("api-gw-01", "ebs-01"): {"SEG", "FW"},
    ("conf-01", "jump-01"): {"EDR_D"},
    ("conf-01", "dc-01"): {"IDM"},
    ("weblogic-01", "ebs-01"): {"SEG"},
    ("weblogic-01", "rpt-dw"): {"DBF", "SEG"},
    ("dc-01", "adcs-01"): {"IDM", "CERT"},
    ("dc-01", "print-01"): {"SEG"},
    ("dc-01", "file-01"): {"SEG"},
    ("dc-01", "vcenter-01"): {"SEG", "HARD"},
    ("dc-01", "jump-01"): {"PAM", "MFA"},
    ("adcs-01", "jump-01"): {"PAM", "MFA", "SEG"},
    ("print-01", "dc-01"): {"IDM"},
    ("vcenter-01", "cbs-db"): {"SEG", "HARD"},
    ("vcenter-01", "pay-sw"): {"SEG", "HARD"},
    ("jump-01", "cbs-db"): {"PAM", "MFA", "SEG"},
    ("jump-01", "pay-sw"): {"PAM", "MFA", "SEG"},
    ("jump-01", "cust-pii"): {"PAM", "SEG"},
    ("file-01", "cust-pii"): {"DLP", "SEG"},
    ("ebs-01", "cbs-db"): {"DBF", "SEG", "PAM"},
}

TRUST_RHO = 0.35   # base traversal probability for a trust edge with no CVE

# Cost model parameters (INR).  Fully-loaded rates.
RATE_ENG = 2400.0        # engineer / hour
RATE_QA = 1800.0         # test engineer / hour
COST_INCIDENT = 4_500_000.0   # expected cost of a failed change requiring rollback

# Per-host remediation profile: (patch hours, test cycles, test hrs/cycle,
# downtime hours, business rate/hr, rollback probability)
REMEDIATION = {
    "vpn-gw-01":     (4.0, 2, 6.0, 2.0, 180_000, 0.15),
    "pan-fw-01":     (3.0, 2, 6.0, 1.5, 180_000, 0.12),
    "web-portal-01": (2.0, 3, 8.0, 1.0, 240_000, 0.10),
    "mft-01":        (3.0, 2, 5.0, 2.0, 60_000, 0.10),
    "mail-01":       (5.0, 2, 8.0, 3.0, 90_000, 0.18),
    "lb-01":         (4.0, 2, 6.0, 2.0, 240_000, 0.15),
    "rdp-bastion-01": (2.0, 1, 3.0, 1.0, 20_000, 0.05),
    "app-jboss-01":  (2.5, 3, 10.0, 1.5, 200_000, 0.12),
    "weblogic-01":   (6.0, 3, 12.0, 4.0, 200_000, 0.22),
    "conf-01":       (2.0, 1, 4.0, 1.0, 15_000, 0.08),
    "api-gw-01":     (2.0, 2, 6.0, 1.0, 220_000, 0.10),
    "dc-01":         (3.0, 2, 8.0, 2.0, 300_000, 0.20),
    "adcs-01":       (4.0, 2, 8.0, 2.0, 120_000, 0.20),
    "print-01":      (1.5, 1, 2.0, 0.5, 10_000, 0.05),
    "vcenter-01":    (5.0, 2, 10.0, 4.0, 260_000, 0.18),
    "jump-01":       (2.0, 1, 4.0, 1.0, 40_000, 0.06),
    "file-01":       (2.0, 1, 3.0, 1.0, 30_000, 0.08),
    "ebs-01":        (8.0, 3, 16.0, 6.0, 260_000, 0.25),
}


def remediation_cost(host):
    n = HOST_COUNT[host]
    hp, nc, ht, td, rb_rate, p_rb = REMEDIATION[host]
    c_labour = n * hp * RATE_ENG
    c_test = nc * ht * RATE_QA
    c_down = n * td * rb_rate
    c_risk = p_rb * COST_INCIDENT
    return c_labour + c_test + c_down + c_risk, dict(
        labour=c_labour, test=c_test, downtime=c_down, risk=c_risk)


