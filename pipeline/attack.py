"""MITRE ATT&CK (Enterprise) techniques Intel60 can tag stories with.

The AI may only pick IDs from this list, so a made-up or mistyped ID is dropped instead of
shown. Top-level techniques only: news stories rarely say enough to name a sub-technique.
"""

TECHNIQUES = {
    # reconnaissance and resource development
    "T1595": "Active Scanning",
    "T1598": "Phishing for Information",
    "T1583": "Acquire Infrastructure",
    "T1588": "Obtain Capabilities",
    # initial access
    "T1566": "Phishing",
    "T1190": "Exploit Public-Facing Application",
    "T1133": "External Remote Services",
    "T1078": "Valid Accounts",
    "T1195": "Supply Chain Compromise",
    "T1189": "Drive-by Compromise",
    "T1199": "Trusted Relationship",
    "T1200": "Hardware Additions",
    "T1091": "Replication Through Removable Media",
    # execution
    "T1059": "Command and Scripting Interpreter",
    "T1203": "Exploitation for Client Execution",
    "T1204": "User Execution",
    "T1053": "Scheduled Task/Job",
    "T1047": "Windows Management Instrumentation",
    "T1569": "System Services",
    "T1072": "Software Deployment Tools",
    # persistence and privilege escalation
    "T1505": "Server Software Component",
    "T1543": "Create or Modify System Process",
    "T1547": "Boot or Logon Autostart Execution",
    "T1136": "Create Account",
    "T1098": "Account Manipulation",
    "T1574": "Hijack Execution Flow",
    "T1068": "Exploitation for Privilege Escalation",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1055": "Process Injection",
    # defense evasion
    "T1562": "Impair Defenses",
    "T1070": "Indicator Removal",
    "T1027": "Obfuscated Files or Information",
    "T1036": "Masquerading",
    "T1218": "System Binary Proxy Execution",
    # credential access
    "T1003": "OS Credential Dumping",
    "T1110": "Brute Force",
    "T1555": "Credentials from Password Stores",
    "T1552": "Unsecured Credentials",
    "T1557": "Adversary-in-the-Middle",
    "T1539": "Steal Web Session Cookie",
    "T1528": "Steal Application Access Token",
    "T1606": "Forge Web Credentials",
    "T1649": "Steal or Forge Authentication Certificates",
    "T1111": "Multi-Factor Authentication Interception",
    "T1621": "Multi-Factor Authentication Request Generation",
    # discovery and lateral movement
    "T1082": "System Information Discovery",
    "T1046": "Network Service Discovery",
    "T1087": "Account Discovery",
    "T1021": "Remote Services",
    "T1210": "Exploitation of Remote Services",
    "T1570": "Lateral Tool Transfer",
    # collection
    "T1005": "Data from Local System",
    "T1114": "Email Collection",
    "T1213": "Data from Information Repositories",
    "T1530": "Data from Cloud Storage",
    "T1560": "Archive Collected Data",
    # command and control
    "T1071": "Application Layer Protocol",
    "T1105": "Ingress Tool Transfer",
    "T1219": "Remote Access Tools",
    "T1090": "Proxy",
    "T1572": "Protocol Tunneling",
    # exfiltration
    "T1041": "Exfiltration Over C2 Channel",
    "T1567": "Exfiltration Over Web Service",
    # impact
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1485": "Data Destruction",
    "T1489": "Service Stop",
    "T1498": "Network Denial of Service",
    "T1499": "Endpoint Denial of Service",
    "T1496": "Resource Hijacking",
    "T1565": "Data Manipulation",
    "T1657": "Financial Theft",
    "T1491": "Defacement",
}

MAX_PER_STORY = 2


def prompt_list():
    """The technique list for the AI prompt, one "ID Name" per line."""
    return "\n".join(f"  {tid} {name}" for tid, name in TECHNIQUES.items())


def clean_ids(ids):
    """Keeps known technique IDs only (sub-technique IDs fall back to their parent), at most MAX_PER_STORY."""
    out = []
    for tid in ids if isinstance(ids, list) else []:
        tid = str(tid).strip().upper().split(".")[0]
        if tid in TECHNIQUES and tid not in [t["id"] for t in out]:
            out.append({"id": tid, "name": TECHNIQUES[tid]})
    return out[:MAX_PER_STORY]
