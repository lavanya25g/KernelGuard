from bcc import BPF
import ctypes

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>

struct event_t {
    u32 pid;
    u32 uid;
    char comm[16];
    char filename[256];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    struct event_t event = {};

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    event.pid = pid_tgid >> 32;
    event.uid = uid_gid & 0xFFFFFFFF;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    bpf_probe_read_user_str(
        &event.filename,
        sizeof(event.filename),
        args->filename
    );

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}
"""

class Event(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint),
        ("uid", ctypes.c_uint),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256),
    ]


def print_event(cpu, data, size):
    event = ctypes.cast(data, ctypes.POINTER(Event)).contents

    command = event.comm.decode("utf-8", "replace")
    filename = event.filename.decode("utf-8", "replace")

    print(
        f"{event.pid:<10} "
        f"{event.uid:<10} "
        f"{command:<18} "
        f"{filename}"
    )


def main():
    print("[KernelGuard] Loading eBPF process monitor...")

    bpf = BPF(text=BPF_PROGRAM)

    bpf["events"].open_perf_buffer(print_event)

    print("[KernelGuard] Monitoring execve events.")
    print("Press Ctrl+C to stop.\n")

    print(f"{'PID':<10} {'UID':<10} {'COMMAND':<18} FILENAME")
    print("-" * 75)

    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        print("\n[KernelGuard] Monitoring stopped.")


if __name__ == "__main__":
    main()
