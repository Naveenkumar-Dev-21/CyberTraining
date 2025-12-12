
# Deep Research: OS Security (Linux & Windows) & Packet Analysis (Wireshark)

## 1. Operating System Security (Linux & Windows)

### 1.1 Introduction
Operating System Security refers to mechanisms and techniques that protect the OS from threats, vulnerabilities, and unauthorized access. Linux and Windows implement distinct architectures but share similar security goals.

### 1.2 Security Architecture Comparison
#### Linux
- Open-source kernel allowing transparent auditing.
- Uses DAC, MAC (SELinux/AppArmor), capabilities.
- Strong permissions and file ownership model.
- Package-based patching and modular hardening.

#### Windows
- Closed-source with centralized management.
- Uses ACL-based security, UAC, and domain policies.
- Integrated Defender ecosystem for protection.
- Extensive event logging via Event Viewer.

### 1.3 Authentication Mechanisms
- **Linux:** PAM, shadow hashing, SSH keys, MFA.
- **Windows:** NTLM, Kerberos, Credential Guard, biometrics.

### 1.4 Authorization & Access Control
- **Linux:** chmod, chown, ACL, SELinux contexts.
- **Windows:** NTFS permissions, DACL/SACL, Group Policies.

### 1.5 Logging & Auditing
- **Linux:** /var/log (auth.log, syslog), auditd.
- **Windows:** Event Viewer, Sysmon, PowerShell logs.

### 1.6 Malware & Threat Protection
- **Linux:** ClamAV, Fail2Ban, RKHunter.
- **Windows:** Defender, SmartScreen, Application Control.

### 1.7 Hardening Techniques
- Disable unused services.
- Use encryption (BitLocker/LUKS).
- Enforce least privilege.
- Patch frequently and automate updates.

---

