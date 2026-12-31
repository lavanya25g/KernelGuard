from bcc import BPF
import ctypes
import gc

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>

struct event_t {
    u32 pid;
    u32 uid;
    u32 fd;
    u64 count;
    char comm[16];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_write)
{
    struct event_t event = {};

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    event.pid = pid_tgid >> 32;
    event.uid = uid_gid & 0xFFFFFFFF;
    event.fd = args->fd;
    event.count = args->count;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}
"""

class Event(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint),
        ("uid", ctypes.c_uint),
        ("fd", ctypes.c_uint),
        ("count", ctypes.c_ulonglong),
        ("comm", ctypes.c_char * 16),
    ]


captured_events = []
MAX_EVENTS = 1000


def collect_event(cpu, data, size):
    if len(captured_events) >= MAX_EVENTS:
        return

    event = ctypes.cast(data, ctypes.POINTER(Event)).contents

    captured_events.append({
        "pid": event.pid,
        "uid": event.uid,
        "fd": event.fd,
        "count": event.count,
        "command": event.comm.decode("utf-8", "replace")
    })


def main():
    print("[KernelGuard] Loading eBPF filesystem write monitor...")

    bpf = BPF(text=BPF_PROGRAM)
    bpf["events"].open_perf_buffer(collect_event)

    print("[KernelGuard] Monitoring write system calls.")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        pass

    # Stop the eBPF monitor before displaying collected events.
    del bpf
    gc.collect()

    print("\n[KernelGuard] Monitoring stopped.")
    print(f"Captured events: {len(captured_events)}")
    print("-" * 70)
    print(f"{'PID':<10} {'UID':<10} {'FD':<10} {'BYTES':<12} COMMAND")
    print("-" * 70)

    for event in captured_events:
        print(
            f"{event['pid']:<10} "
            f"{event['uid']:<10} "
            f"{event['fd']:<10} "
            f"{event['count']:<12} "
            f"{event['command']}"
        )


if __name__ == "__main__":
    main()
