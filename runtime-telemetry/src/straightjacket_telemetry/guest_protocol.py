"""Bounded, consumer-independent decoding of pinned remote-sink raw syscalls."""

import base64
import binascii
import struct
from typing import Any

from google.protobuf import descriptor_pb2, descriptor_pool, json_format, message_factory
from google.protobuf.message import DecodeError

# Field numbers/types mirror the public release-20261109.0 common/syscall protos.
schema = descriptor_pb2.FileDescriptorProto(
    name="straightjacket_guest.proto", package="straightjacket.guest", syntax="proto3"
)


def message(name: str, fields: list[tuple[str, int, int, str]]) -> None:
    definition = schema.message_type.add(name=name)
    for field_name, number, field_type, type_name in fields:
        field = definition.field.add(
            name=field_name,
            number=number,
            type=field_type,
            label=descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL,
        )
        if type_name:
            field.type_name = ".straightjacket.guest." + type_name


INT64, INT32, UINT64, UINT32, STRING, BOOL, MESSAGE = 3, 5, 4, 13, 9, 8, 11
message(
    "Credentials",
    [
        (name, number, UINT32, "")
        for number, name in enumerate(
            ("real_uid", "effective_uid", "saved_uid", "real_gid", "effective_gid", "saved_gid"), 1
        )
    ],
)
message(
    "ContextData",
    [
        ("time_ns", 1, INT64, ""),
        ("thread_id", 2, INT32, ""),
        ("thread_start_time_ns", 3, INT64, ""),
        ("thread_group_id", 4, INT32, ""),
        ("thread_group_start_time_ns", 5, INT64, ""),
        ("container_id", 6, STRING, ""),
        ("credentials", 7, MESSAGE, "Credentials"),
        ("cwd", 8, STRING, ""),
        ("process_name", 9, STRING, ""),
        ("parent_thread_group_id", 10, INT32, ""),
        ("is_exec_session", 11, BOOL, ""),
    ],
)
message("Exit", [("result", 1, INT64, ""), ("errorno", 2, INT64, "")])
message(
    "Syscall",
    [
        ("context_data", 1, MESSAGE, "ContextData"),
        ("exit", 2, MESSAGE, "Exit"),
        ("sysno", 4, UINT64, ""),
        *[(f"arg{index}", index + 4, UINT64, "") for index in range(1, 7)],
    ],
)
pool = descriptor_pool.DescriptorPool()
pool.Add(schema)
Syscall = message_factory.GetMessageClass(
    pool.FindMessageTypeByName("straightjacket.guest.Syscall")
)
# Linux x86_64 ABI number/name data, not the collector host's syscall ABI:
# https://github.com/torvalds/linux/blob/v6.18/arch/x86/entry/syscalls/syscall_64.tbl
SYSCALL_NAMES = dict(
    enumerate(
        """
        read write open close stat fstat lstat poll lseek mmap mprotect munmap brk
        rt_sigaction rt_sigprocmask rt_sigreturn ioctl pread64 pwrite64 readv writev
        access pipe select sched_yield mremap msync mincore madvise shmget shmat shmctl
        dup dup2 pause nanosleep getitimer alarm setitimer getpid sendfile socket connect
        accept sendto recvfrom sendmsg recvmsg shutdown bind listen getsockname getpeername
        socketpair setsockopt getsockopt clone fork vfork execve exit wait4 kill uname
        semget semop semctl shmdt msgget msgsnd msgrcv msgctl fcntl flock fsync fdatasync
        truncate ftruncate getdents getcwd chdir fchdir rename mkdir rmdir creat link
        unlink symlink readlink chmod fchmod chown fchown lchown umask gettimeofday
        getrlimit getrusage sysinfo times ptrace getuid syslog getgid setuid setgid
        geteuid getegid setpgid getppid getpgrp setsid setreuid setregid getgroups
        setgroups setresuid getresuid setresgid getresgid getpgid setfsuid setfsgid
        getsid capget capset rt_sigpending rt_sigtimedwait rt_sigqueueinfo rt_sigsuspend
        sigaltstack utime mknod uselib personality ustat statfs fstatfs sysfs getpriority
        setpriority sched_setparam sched_getparam sched_setscheduler sched_getscheduler
        sched_get_priority_max sched_get_priority_min sched_rr_get_interval mlock munlock
        mlockall munlockall vhangup modify_ldt pivot_root _sysctl prctl arch_prctl adjtimex
        setrlimit chroot sync acct settimeofday mount umount2 swapon swapoff reboot
        sethostname setdomainname iopl ioperm create_module init_module delete_module
        get_kernel_syms query_module quotactl nfsservctl getpmsg putpmsg afs_syscall tuxcall
        security gettid readahead setxattr lsetxattr fsetxattr getxattr lgetxattr fgetxattr
        listxattr llistxattr flistxattr removexattr lremovexattr fremovexattr tkill time
        futex sched_setaffinity sched_getaffinity set_thread_area io_setup io_destroy
        io_getevents io_submit io_cancel get_thread_area lookup_dcookie epoll_create
        epoll_ctl_old epoll_wait_old remap_file_pages getdents64 set_tid_address
        restart_syscall semtimedop fadvise64 timer_create timer_settime timer_gettime
        timer_getoverrun timer_delete clock_settime clock_gettime clock_getres
        clock_nanosleep exit_group epoll_wait epoll_ctl tgkill utimes vserver mbind
        set_mempolicy get_mempolicy mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify
        mq_getsetattr kexec_load waitid add_key request_key keyctl ioprio_set ioprio_get
        inotify_init inotify_add_watch inotify_rm_watch migrate_pages openat mkdirat
        mknodat fchownat futimesat newfstatat unlinkat renameat linkat symlinkat readlinkat
        fchmodat faccessat pselect6 ppoll unshare set_robust_list get_robust_list splice tee
        sync_file_range vmsplice move_pages utimensat epoll_pwait signalfd timerfd_create
        eventfd fallocate timerfd_settime timerfd_gettime accept4 signalfd4 eventfd2
        epoll_create1 dup3 pipe2 inotify_init1 preadv pwritev rt_tgsigqueueinfo
        perf_event_open recvmmsg fanotify_init fanotify_mark prlimit64 name_to_handle_at
        open_by_handle_at clock_adjtime syncfs sendmmsg setns getcpu process_vm_readv
        process_vm_writev kcmp finit_module sched_setattr sched_getattr renameat2 seccomp
        getrandom memfd_create kexec_file_load bpf execveat userfaultfd membarrier mlock2
        copy_file_range preadv2 pwritev2 pkey_mprotect pkey_alloc pkey_free statx
        io_pgetevents rseq uretprobe uprobe
        """.split()
    )
)
SYSCALL_NAMES.update(
    enumerate(
        """
        pidfd_send_signal io_uring_setup io_uring_enter io_uring_register open_tree
        move_mount fsopen fsconfig fsmount fspick pidfd_open clone3 close_range openat2
        pidfd_getfd faccessat2 process_madvise epoll_pwait2 mount_setattr quotactl_fd
        landlock_create_ruleset landlock_add_rule landlock_restrict_self memfd_secret
        process_mrelease futex_waitv set_mempolicy_home_node cachestat fchmodat2
        map_shadow_stack futex_wake futex_wait futex_requeue statmount listmount
        lsm_get_self_attr lsm_set_self_attr lsm_list_modules mseal setxattrat getxattrat
        listxattrat removexattrat open_tree_attr file_getattr file_setattr
        """.split(),
        start=424,
    )
)
ARGUMENT_NAMES = {
    "read": ("fd", "buffer_address", "count"),
    "write": ("fd", "buffer_address", "count"),
    "open": ("path_address", "flags", "mode"),
    "close": ("fd",),
    "stat": ("path_address", "stat_address"),
    "fstat": ("fd", "stat_address"),
    "lstat": ("path_address", "stat_address"),
    "lseek": ("fd", "offset", "whence"),
    "ioctl": ("fd", "request", "argument"),
    "pread64": ("fd", "buffer_address", "count", "offset"),
    "pwrite64": ("fd", "buffer_address", "count", "offset"),
    "readv": ("fd", "iovec_address", "iov_count"),
    "writev": ("fd", "iovec_address", "iov_count"),
    "access": ("path_address", "mode"),
    "dup": ("fd",),
    "dup2": ("fd", "newfd"),
    "fcntl": ("fd", "command", "argument"),
    "fsync": ("fd",),
    "fdatasync": ("fd",),
    "openat": ("dirfd", "path_address", "flags", "mode"),
    "newfstatat": ("dirfd", "path_address", "stat_address", "flags"),
    "dup3": ("fd", "newfd", "flags"),
    "openat2": ("dirfd", "path_address", "how_address", "size"),
}


def format_syscall(value: dict[str, Any]) -> str:
    name = value.get("syscall_name") or f"unknown_syscall_{value['sysno']}"
    arguments = value["arguments"]
    labels = ARGUMENT_NAMES.get(name)
    if labels is None:
        rendered = "raw_args=[" + ", ".join(arguments) + "]"
    else:
        parts = []
        for label, argument in zip(labels, arguments, strict=False):
            number = int(argument)
            if label in ("fd", "dirfd", "newfd"):
                number = (number + (1 << 31)) % (1 << 32) - (1 << 31)
            elif label == "offset":
                number = (number + (1 << 63)) % (1 << 64) - (1 << 63)
            text = hex(number) if label.endswith("_address") else str(number)
            parts.append(f"{label}={text}")
        rendered = ", ".join(parts)
    result = f"{name}({rendered})"
    if value["phase"] == "exit":
        outcome = value["exit"]
        result += f" = {outcome['result']}"
        if int(outcome["errorno"]):
            result += f" (errno={outcome['errorno']})"
    return result + f" [{value['phase']}]"


def decode_frame(encoded: str) -> dict[str, Any]:
    if len(encoded) > 65_536:
        raise ValueError("Guest frame exceeds the 48 KiB wire limit.")
    try:
        packet = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("Invalid guest frame encoding.") from error
    if not 8 <= len(packet) <= 49_152:
        raise ValueError("Guest frame has an invalid length.")
    header_size, message_type, dropped = struct.unpack_from("<HHI", packet)
    if not 8 <= header_size <= len(packet):
        raise ValueError("Guest frame has an invalid header length.")
    if message_type != 6:
        return {"unsupported_type": message_type, "upstream_dropped_total": dropped}
    value = Syscall()
    try:
        value.ParseFromString(packet[header_size:])
    except DecodeError as error:
        raise ValueError("Invalid guest syscall protobuf.") from error
    result = json_format.MessageToDict(value, preserving_proto_field_name=True)
    result.setdefault("sysno", "0")
    result["syscall_name"] = SYSCALL_NAMES.get(int(result["sysno"]))
    result["arguments"] = [result.get(f"arg{index}", "0") for index in range(1, 7)]
    result["phase"] = "exit" if value.HasField("exit") else "enter"
    if result["phase"] == "exit":
        result["exit"].setdefault("result", "0")
        result["exit"].setdefault("errorno", "0")
    result["upstream_dropped_total"] = dropped
    return result
