# 🛡️ KernelGuard
### eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux-based runtime security sandbox designed to monitor and restrict potentially harmful activities performed by untrusted Python programs.

It leverages **eBPF (Extended Berkeley Packet Filter)** and Python's BCC (BPF Compiler Collection) to monitor selected system-level activities and enforce security policies at the kernel level.

## 📌 Problem Statement

Running untrusted Python scripts or third-party packages with regular user permissions can expose a system to security risks, including unauthorized network connections, suspicious file modifications, and potentially malicious process execution.

Traditional Python-level sandboxing may not provide sufficient protection against low-level system operations.

KernelGuard aims to address this challenge through kernel-level monitoring and security enforcement.

## 🎯 Project Objectives

- Monitor system calls made by targeted Python processes.
- Detect unauthorized network connection attempts.
- Monitor suspicious filesystem write operations.
- Implement process-level monitoring using PID filtering.
- Enforce security policies to restrict unauthorized activities.
- Generate real-time security alerts.
- Provide a simple command-line interface for users.

## ⚙️ Technology Stack

- **Programming Languages:** Python, C
- **Kernel Technology:** eBPF
- **Framework:** BCC (BPF Compiler Collection)
- **Operating System:** Linux
- **Configuration:** JSON
- **CLI:** Python argparse
- **Service Management:** systemd

## 🧩 Key Modules

1. **eBPF Monitoring:** Kernel-level monitoring of selected system activities.
2. **Python BCC Controller:** Loads eBPF programs and processes security events.
3. **Process Filtering:** Restricts monitoring to targeted processes.
4. **Policy Engine:** Evaluates configurable security rules.
5. **Security CLI:** Provides commands to execute and monitor untrusted Python scripts.
6. **Alert System:** Reports suspicious or blocked activities.

## 🗓️ Development Roadmap

| Week | Development Goals |
|---|---|
| Week 1 | eBPF fundamentals and BCC integration |
| Week 2 | Network and filesystem monitoring with PID filtering |
| Week 3 | Active blocking and JSON-based policy engine |
| Week 4 | CLI development, systemd integration and final testing |

## 📂 Project Status

**Status:** Initial Setup / In Development

This project is currently under development as part of the Infotact Solutions internship program.

## 🚀 Future Scope

- Advanced runtime threat detection.
- Configurable security policies.
- Improved monitoring and performance optimization.
- Detailed security event logging.
- Enhanced process isolation and enforcement.

## 👩‍💻 Developer

**Lavanya Galagali**

Individual internship project – Infotact Solutions.

---

*KernelGuard – Monitor. Detect. Protect.*
