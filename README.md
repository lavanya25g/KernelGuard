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

## Day 1 – Environment Setup and eBPF Verification

**Date:** 24 December 2026

### Completed Tasks

- Set up WSL2 with Ubuntu 26.04.1 LTS.
- Installed development tools: GCC, Clang, LLVM, Git and Python.
- Verified the WSL2 Linux kernel version: `6.18.58.1-microsoft-standard-WSL2`.
- Inspected kernel configuration and confirmed support for:
  - `CONFIG_BPF`
  - `CONFIG_BPF_SYSCALL`
  - `CONFIG_BPF_JIT`
  - `CONFIG_BPF_EVENTS`
  - `CONFIG_BPF_LSM`
  - `CONFIG_CGROUP_BPF`
  - `CONFIG_KPROBES`
  - `CONFIG_FTRACE`
- Installed and verified `bpftool v7.7.0`.
- Inspected available eBPF helpers and kernel capabilities.
- Confirmed that eBPF programs are already loaded in the WSL2 kernel.
- Installed BCC tools, Python bindings and development libraries.
- Successfully verified Python BCC integration using `from bcc import BPF`.

### Development Environment

| Component | Version |
|---|---|
| OS | Ubuntu 26.04.1 LTS (WSL2) |
| Python | 3.14.4 |
| Clang | 21.1.8 |
| LLVM | 21.1.8 |
| Git | 2.53.0 |
| bpftool | 7.7.0 |
| BCC | 0.35.0 |

### Verification Notes

- Kernel-level eBPF configuration options are enabled.
- Existing cgroup-based eBPF programs are visible through `bpftool`.
- Tracefs is mounted and the syscall tracing event category is present.
- The BPF filesystem mount and individual `execve` tracepoint availability still require verification.
- Runtime BPF LSM activation has not yet been confirmed.

### Pending Tasks

- Verify the `execve` syscall tracepoint.
- Create the KernelGuard source-code structure.
- Develop and test the first custom eBPF process-monitoring program.
- Implement the Python BCC controller.
- Continue with network and filesystem monitoring.

**Day 1 Outcome:** Development environment prepared, eBPF kernel capabilities inspected, and BCC successfully integrated with Python.

The first custom KernelGuard monitoring program is the next development milestone.

## Day 2 – Linux Process Execution Monitoring

### Objectives
Explore Linux kernel tracing and understand how process execution events can be monitored using tracepoints.

### Work Completed

- Explored the Linux `tracefs` filesystem.
- Located the `sys_enter_execve` system call tracepoint.
- Inspected the tracepoint event format and identified important fields:
  - `common_pid` – Process ID.
  - `__syscall_nr` – System call number.
  - `filename` – Executable filename.
  - `argv` – Command-line arguments.
  - `envp` – Environment variables.
- Enabled the `sys_enter_execve` tracepoint.
- Used `trace_pipe` to observe live process execution events.
- Successfully verified that Linux records process execution activity.

### Commands Explored

```bash
sudo ls /sys/kernel/tracing/events/syscalls/sys_enter_execve/

sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_execve/format

sudo sh -c 'echo 1 > /sys/kernel/tracing/events/syscalls/sys_enter_execve/enable'

sudo cat /sys/kernel/tracing/trace_pipe
```

### Key Learnings

- Understanding Linux system calls.
- Introduction to kernel tracepoints.
- Exploring tracefs.
- Observing process execution events.
- Understanding how kernel-level monitoring works.

### Next Steps

- Develop an eBPF program to capture process execution events.
- Integrate process monitoring into KernelGuard.
- Process and analyze captured events.
- Test the monitoring functionality.

## 👩‍💻 Developer

**Lavanya Galagali**

Individual internship project – Infotact Solutions.

---

*KernelGuard – Monitor. Detect. Protect.*
