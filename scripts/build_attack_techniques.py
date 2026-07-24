"""One-off builder for data/attack_techniques.json.

~30 real MITRE ATT&CK (Enterprise) technique IDs/names/tactics, spanning
reconnaissance through impact, each hand-annotated with the preconditions
attack.py checks against a host (required_service/required_os_family/
requires_weakness/requires_has_edr/requires_domain_joined), the short
observable(s) a defender would look for, the control that would have
caught it, and which synthetic log format it renders into.

A JSON file with this much nested structure is easier to get right built
as Python literals than hand-typed as raw JSON - run this once whenever
the technique list changes; the output is what's actually committed and
loaded at runtime (attack.load_attack_techniques), not this script.
"""

import json
from pathlib import Path

TECHNIQUES = [
    # -- reconnaissance -----------------------------------------------------
    dict(technique_id="T1595", name="Active Scanning", tactic="reconnaissance",
         preconditions={},
         observables=["Sequential connection attempts across multiple ports from a single external IP"],
         missed_control="No perimeter IDS/IPS alerting on port-scan patterns",
         log_format="firewall"),
    dict(technique_id="T1592", name="Gather Victim Host Information", tactic="reconnaissance",
         preconditions={},
         observables=["External enumeration of exposed service banners"],
         missed_control="No banner-grabbing detection on public-facing services",
         log_format="web_access"),

    # -- initial-access -------------------------------------------------------
    dict(technique_id="T1190", name="Exploit Public-Facing Application", tactic="initial-access",
         preconditions={"required_service": ["http", "ssh", "rdp"], "requires_weakness": True},
         observables=["Exploit payload against a known CVE on an exposed service"],
         missed_control="Vulnerable service was not patched or virtually patched by a WAF/IPS",
         log_format="web_access"),
    dict(technique_id="T1133", name="External Remote Services", tactic="initial-access",
         preconditions={"required_service": ["rdp", "ssh"]},
         observables=["Authenticated external login via an internet-facing remote access service"],
         missed_control="No MFA enforced on internet-facing remote access",
         log_format="auth"),

    # -- execution ------------------------------------------------------------
    dict(technique_id="T1059", name="Command and Scripting Interpreter", tactic="execution",
         preconditions={},
         observables=["Interactive shell/script execution following initial foothold"],
         missed_control="No application control or script-block logging reviewed",
         log_format="sysmon"),

    # -- persistence ------------------------------------------------------------
    dict(technique_id="T1136", name="Create Account", tactic="persistence",
         preconditions={"required_os_family": "windows"},
         observables=["New local or domain account created shortly after compromise"],
         missed_control="No alerting on out-of-band account creation",
         log_format="windows_event"),
    dict(technique_id="T1547", name="Boot or Logon Autostart Execution", tactic="persistence",
         preconditions={},
         observables=["New autorun registry key or startup entry"],
         missed_control="No baseline monitoring of autostart locations",
         log_format="sysmon"),

    # -- privilege-escalation ---------------------------------------------------
    dict(technique_id="T1068", name="Exploitation for Privilege Escalation", tactic="privilege-escalation",
         preconditions={"requires_weakness": True},
         observables=["Local privilege escalation exploit executed"],
         missed_control="Host missing security patches for a known local privilege-escalation CVE",
         log_format="sysmon"),

    # -- defense-evasion ---------------------------------------------------------
    dict(technique_id="T1562", name="Impair Defenses", tactic="defense-evasion",
         preconditions={"requires_has_edr": True},
         observables=["Endpoint protection service stopped or tampered with"],
         missed_control="No tamper-protection or alerting on EDR service state changes",
         log_format="windows_event"),
    dict(technique_id="T1070", name="Indicator Removal", tactic="defense-evasion",
         preconditions={},
         observables=["Event log cleared shortly after suspicious activity"],
         missed_control="No centralized/forwarded logging that survives local log clearing",
         log_format="windows_event"),
    dict(technique_id="T1036", name="Masquerading", tactic="defense-evasion",
         preconditions={},
         observables=["Renamed system binary executed from an unusual path"],
         missed_control="No process-path or hash validation against known-good baselines",
         log_format="sysmon"),

    # -- credential-access ---------------------------------------------------------
    dict(technique_id="T1110", name="Brute Force", tactic="credential-access",
         preconditions={"required_service": ["rdp", "ssh"]},
         observables=["Repeated failed authentication attempts followed by a success"],
         missed_control="No account lockout or rate-limiting on the exposed auth service",
         log_format="auth"),
    dict(technique_id="T1003", name="OS Credential Dumping", tactic="credential-access",
         preconditions={"required_os_family": "windows"},
         observables=["LSASS process memory access from an unusual process"],
         missed_control="No LSASS protection (Credential Guard) or EDR alerting on memory access",
         log_format="sysmon"),
    dict(technique_id="T1558", name="Steal or Forge Kerberos Tickets", tactic="credential-access",
         preconditions={"required_os_family": "windows", "requires_domain_joined": True},
         observables=["Abnormal volume of Kerberos service ticket requests (kerberoasting pattern)"],
         missed_control="No monitoring for excessive TGS requests or weak service-account passwords",
         log_format="windows_event"),
    dict(technique_id="T1552", name="Unsecured Credentials", tactic="credential-access",
         preconditions={},
         observables=["Plaintext credentials found in a configuration file or share"],
         missed_control="No secrets-scanning of shares or configuration files",
         log_format="sysmon"),

    # -- discovery ------------------------------------------------------------
    dict(technique_id="T1082", name="System Information Discovery", tactic="discovery",
         preconditions={},
         observables=["Reconnaissance commands enumerating OS/system configuration"],
         missed_control="No command-line logging or alerting for discovery commands",
         log_format="sysmon"),
    dict(technique_id="T1018", name="Remote System Discovery", tactic="discovery",
         preconditions={},
         observables=["Network enumeration sweeping internal address ranges"],
         missed_control="No internal IDS for scan-pattern traffic",
         log_format="firewall"),
    dict(technique_id="T1087", name="Account Discovery", tactic="discovery",
         preconditions={"required_os_family": "windows", "requires_domain_joined": True},
         observables=["Bulk enumeration of domain accounts or groups"],
         missed_control="No alerting on abnormal Active Directory enumeration",
         log_format="windows_event"),
    dict(technique_id="T1046", name="Network Service Scanning", tactic="discovery",
         preconditions={},
         observables=["Sequential port probes against internal hosts"],
         missed_control="No internal segmentation or IDS between the compromised host and the rest of the network",
         log_format="firewall"),

    # -- lateral-movement ---------------------------------------------------------
    dict(technique_id="T1021", name="Remote Services", tactic="lateral-movement",
         preconditions={"required_service": ["rdp", "ssh", "smb"]},
         observables=["Lateral authentication using a valid remote access service"],
         missed_control="No restriction on lateral RDP/SSH/SMB between workstations and servers",
         log_format="windows_event"),
    dict(technique_id="T1550", name="Use Alternate Authentication Material", tactic="lateral-movement",
         preconditions={"required_os_family": "windows", "required_service": ["smb"]},
         observables=["Authentication using a hashed credential rather than a password (pass-the-hash pattern)"],
         missed_control="No NTLM relay mitigations or Credential Guard",
         log_format="windows_event"),
    dict(technique_id="T1080", name="Taint Shared Content", tactic="lateral-movement",
         preconditions={"required_service": ["smb"]},
         observables=["Malicious content written to a shared network folder"],
         missed_control="No AV/EDR scanning of file shares",
         log_format="sysmon"),

    # -- collection ------------------------------------------------------------
    dict(technique_id="T1005", name="Data from Local System", tactic="collection",
         preconditions={},
         observables=["Bulk file access/staging on the compromised host"],
         missed_control="No DLP or file-access anomaly detection",
         log_format="sysmon"),
    dict(technique_id="T1039", name="Data from Network Shared Drive", tactic="collection",
         preconditions={"required_service": ["smb"]},
         observables=["Bulk read access across a network share"],
         missed_control="No monitoring of abnormal share-access volume",
         log_format="sysmon"),

    # -- command-and-control ---------------------------------------------------
    dict(technique_id="T1071", name="Application Layer Protocol", tactic="command-and-control",
         preconditions={"required_service": ["http"]},
         observables=["Periodic outbound HTTP beacon-like traffic to an external host"],
         missed_control="No outbound proxy or C2-beaconing detection",
         log_format="web_access"),
    dict(technique_id="T1105", name="Ingress Tool Transfer", tactic="command-and-control",
         preconditions={},
         observables=["Unexpected binary downloaded onto the host from an external source"],
         missed_control="No egress filtering or file-download inspection",
         log_format="firewall"),

    # -- exfiltration ------------------------------------------------------------
    dict(technique_id="T1041", name="Exfiltration Over C2 Channel", tactic="exfiltration",
         preconditions={},
         observables=["Large outbound data transfer over the existing C2 channel"],
         missed_control="No DLP or network anomaly detection on outbound volume",
         log_format="firewall"),
    dict(technique_id="T1567", name="Exfiltration Over Web Service", tactic="exfiltration",
         preconditions={"required_service": ["http"]},
         observables=["Data uploaded to an external web/cloud storage service"],
         missed_control="No CASB or web-upload inspection",
         log_format="web_access"),

    # -- impact ------------------------------------------------------------------
    dict(technique_id="T1486", name="Data Encrypted for Impact", tactic="impact",
         preconditions={},
         observables=["Mass file modification/encryption across the host in a short window"],
         missed_control="No ransomware-behaviour detection (mass file-write rate) or offline backups",
         log_format="sysmon"),
    dict(technique_id="T1489", name="Service Stop", tactic="impact",
         preconditions={"required_os_family": "windows"},
         observables=["Critical service (backup/AV/database) stopped shortly before or after encryption"],
         missed_control="No alerting on critical service state changes",
         log_format="windows_event"),
]


def main() -> None:
    out_path = Path("data/attack_techniques.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(TECHNIQUES, f, indent=2)
    print(f"Wrote {len(TECHNIQUES)} techniques to {out_path}")


if __name__ == "__main__":
    main()
