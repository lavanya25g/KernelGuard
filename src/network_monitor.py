from bcc import BPF
import ctypes

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>

struct event_t {
    u32 pid;
    u32 uid;
    int fd;
    int addrlen;
    char comm[16];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_connect)
{
    struct event_t event = {};

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    event.pid = pid_tgid >> 32;
    event.uid = uid_gid & 0xffffffff;
    event.fd = args->fd;
    event.addrlen = args->addrlen;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}
"""


class Event(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("fd", ctypes.c_int),
        ("addrlen", ctypes.c_int),
        ("comm", ctypes.c_char * 16),
    ]


captured_events = []


def collect_event(cpu, data, size):
    event = ctypes.cast(data, ctypes.POINTER(Event)).contents

    captured_events.append({
        "pid": event.pid,
        "uid": event.uid,
        "fd": event.fd,
        "addrlen": event.addrlen,
        "command": event.comm.decode("utf-8", "replace"),
    })


def main():
    print("[KernelGuard] Loading eBPF network connection monitor...")

    bpf = BPF(text=BPF_PROGRAM)
    bpf["events"].open_perf_buffer(collect_event)

    print("[KernelGuard] Monitoring network connection attempts.")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        pass

    del bpf

    print("\n[KernelGuard] Monitoring stopped.")
    print(f"Captured events: {len(captured_events)}")
    print("-" * 75)
    print(f"{'PID':<10} {'UID':<10} {'FD':<10} {'ADDRLEN':<12} COMMAND")
    print("-" * 75)

    for event in captured_events:
        print(
            f"{event['pid']:<10} "
            f"{event['uid']:<10} "
            f"{event['fd']:<10} "
            f"{event['addrlen']:<12} "
            f"{event['command']}"
        )


if __name__ == "__main__":
    main()
