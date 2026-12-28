// `cfg` mirrors the panic handler below: for the real eBPF target the crate is
// fully no_std, but host-target `cargo check` (rust-analyzer) links std, where
// `no_std` + our panic handler would be a hard "duplicate lang item" error.
#![cfg_attr(target_os = "none", no_std)]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_smp_processor_id,
        bpf_probe_read_kernel,
    },
    macros::{kprobe, map},
    maps::{HashMap, PerCpuArray},
    programs::ProbeContext,
};

/// Key for the DNS events map: source IPv4 address + source port.
/// Must match crates/dns-tracker/src/lib.rs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsKey {
    /// Source IPv4 address, network byte order.
    pub src_ip4: u32,
    /// Source port, host byte order.
    pub src_port: u16,
    pub _pad: u16,
}

/// Value stored in the DNS events map.
/// Must match crates/dns-tracker/src/lib.rs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsEvent {
    pub pid: u32,
    pub comm: [u8; 16],
    pub domain: [u8; 256],
}

/// Per-CPU scratch space for DnsEvent (avoids 512-byte BPF stack limit).
#[map]
static SCRATCH: PerCpuArray<DnsEvent> = PerCpuArray::with_max_entries(1, 0);

/// Published events: DnsKey → DnsEvent.
#[map]
static DNS_EVENTS: HashMap<DnsKey, DnsEvent> = HashMap::with_max_entries(8192, 0);

/// Field offsets inside `struct sock` → `struct sock_common` (x86_64).
/// `struct sock` starts with `sock_common`, so these are offsets from `sk`.
///
/// These were previously 0/2/4/20 — the layout of some other struct — so
/// `skc_family` read netlink-protocol bytes at offset 0, never equalled
/// `AF_INET`, and every query returned early: the map was never written even
/// once the program loaded. Verified against kernel BTF
/// (`pahole -C sock_common /sys/kernel/btf/vmlinux`, Linux 6.18) and matching
/// the constants `sock-tracker-ebpf` already uses. NOTE: BTF-derived, not
/// compile-time CO-RE — re-verify after a major kernel upgrade.
const SKC_FAMILY_OFF: usize = 16; // __u16 skc_family
const SKC_DPORT_OFF: usize = 12; // __be16 skc_dport  (destination port, big-endian)
const SKC_NUM_OFF: usize = 14; // __u16  skc_num    (source port, host-endian)
const SKC_RCV_SADDR_OFF: usize = 4; // __be32 skc_rcv_saddr (IPv4 src, big-endian)

/// msghdr layout (x86_64, Linux 6.x).
/// The __iov pointer (pointer to first iovec) lives at offset 32 inside msghdr.
const MSGHDR_IOV_OFF: usize = 32;

/// kprobe on udp_sendmsg.
/// Kernel: int udp_sendmsg(struct sock *sk, struct msghdr *msg, size_t len)
#[kprobe]
pub fn dns_sendmsg(ctx: ProbeContext) -> u32 {
    match unsafe { try_dns_sendmsg(&ctx) } {
        Ok(()) | Err(()) => 0,
    }
}

#[inline(always)]
unsafe fn try_dns_sendmsg(ctx: &ProbeContext) -> Result<(), ()> {
    // arg0 = struct sock *sk
    let sk_ptr: *const u8 = ctx.arg::<*const u8>(0).ok_or(())?;

    // Filter AF_INET (2).
    let family: u16 =
        bpf_probe_read_kernel(sk_ptr.add(SKC_FAMILY_OFF) as *const u16).map_err(|_| ())?;
    if family != 2 {
        return Ok(());
    }

    // Destination port (big-endian → host).
    let dport_be: u16 =
        bpf_probe_read_kernel(sk_ptr.add(SKC_DPORT_OFF) as *const u16).map_err(|_| ())?;
    if u16::from_be(dport_be) != 53 {
        return Ok(());
    }

    // Source port (already host byte order).
    let src_port: u16 =
        bpf_probe_read_kernel(sk_ptr.add(SKC_NUM_OFF) as *const u16).map_err(|_| ())?;

    // Source IPv4 address (network byte order).
    let src_ip4: u32 =
        bpf_probe_read_kernel(sk_ptr.add(SKC_RCV_SADDR_OFF) as *const u32).map_err(|_| ())?;

    let key = DnsKey {
        src_ip4,
        src_port,
        _pad: 0,
    };

    // Obtain a per-CPU scratch DnsEvent to avoid stack overflow.
    //
    // The index must be this CPU's index — the same one `insert` uses for a
    // per-CPU map. Hard-coding 0 would have every CPU share slot 0, so a
    // second CPU running this probe would overwrite the first CPU's event
    // mid-parse, and the pid/comm/domain in the stored value could come from
    // different queries.
    let cpu = bpf_get_smp_processor_id() as u32;
    let event = SCRATCH.get_ptr_mut(cpu).ok_or(())?;
    // SAFETY: this CPU is the only writer of its own per-CPU slot.
    let event = &mut *event;

    event.pid = (bpf_get_current_pid_tgid() >> 32) as u32;

    // The comm is captured at hook time: it survives the exit race that
    // empties /proc/<pid>/exe for short-lived processes, which is the whole
    // reason DnsEvent carries it. This mirrors `sock-tracker-ebpf`'s
    // `current_comm()`; that program links the same helper (and the memset it
    // lowers to) on this toolchain, so the older "bpf-linker rejects memset"
    // note no longer applies.
    if let Ok(comm) = bpf_get_current_comm() {
        event.comm.copy_from_slice(&comm);
    }

    // arg1 = struct msghdr *msg
    let msg_ptr: *const u8 = ctx.arg::<*const u8>(1).ok_or(())?;

    // Clear domain buffer. Volatile writes: prevents LLVM from recognizing
    // the loop as memset, which bpf-linker cannot lower on no_std eBPF.
    for b in event.domain.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }

    // Parse DNS QNAME from first iovec's payload.
    let _ = parse_qname_from_msg(msg_ptr, &mut event.domain);

    let _ = DNS_EVENTS.insert(&key, event, 0);
    Ok(())
}

/// Read the first iovec from msghdr, then parse DNS QNAME (starts at byte 12).
#[inline(always)]
unsafe fn parse_qname_from_msg(msg_ptr: *const u8, out: &mut [u8; 256]) -> Result<(), ()> {
    // Read the iovec pointer stored at MSGHDR_IOV_OFF inside msghdr.
    let iov_ptr: *const u8 =
        bpf_probe_read_kernel((msg_ptr.add(MSGHDR_IOV_OFF)) as *const *const u8)
            .map_err(|_| ())?;
    if iov_ptr.is_null() {
        return Err(());
    }

    // Read iov_base from the first iovec (offset 0 inside struct iovec).
    let data_ptr: *const u8 =
        bpf_probe_read_kernel(iov_ptr as *const *const u8).map_err(|_| ())?;
    if data_ptr.is_null() {
        return Err(());
    }

    // DNS header = 12 bytes; QNAME follows.
    parse_qname(data_ptr.add(12), out)
}

/// Decode a DNS wire-format QNAME into dot-separated ASCII (null-terminated).
///
/// The previous shape was a nested loop (16 labels × 64 label bytes) whose
/// bounds depended on `label_len`, a scalar read from packet data. Feeding
/// `ptr.add(src + i)` to `bpf_probe_read_kernel` under that scalar made every
/// outer/inner combination a distinct verifier state, and exploration stopped
/// at the instruction limit:
///
/// ```text
/// BPF program is too large. Processed 1000001 insn
/// processed 1000001 insns (limit 1000000) ... total_states 19707
/// ```
///
/// That is what the daemon reported as `EINVAL`. Full log in
/// docs/investigations/2026-11-misattribution.md §9.6.
///
/// This version keeps **one** running pointer (`ptr`, advanced by a bounded
/// amount each step) and **no** data-dependent pointer arithmetic, so the
/// verifier sees a single bounded loop with a constant trip count.
#[inline(always)]
unsafe fn parse_qname(ptr: *const u8, out: &mut [u8; 256]) -> Result<(), ()> {
    let mut dst = 0usize;
    let mut cur = ptr;

    // 254 wire bytes is the maximum QNAME length the format allows; the
    // bound is a literal so the verifier unrolls a fixed number of states.
    for _ in 0..254usize {
        let len: u8 = bpf_probe_read_kernel(cur).map_err(|_| ())?;
        if len == 0 {
            break; // root label: end of QNAME
        }
        // Top two bits set means a compression pointer (or reserved bits);
        // neither belongs in a query's QNAME, so stop.
        if len & 0xC0 != 0 {
            break;
        }
        let label_len = len as usize;
        if label_len > 63 {
            break;
        }

        // Advance past the length byte; `cur` is now the label start.
        cur = cur.add(1);

        if dst > 0 && dst < 254 {
            out[dst] = b'.';
            dst += 1;
        }

        // Copy up to 64 label bytes, again one step at a time on a running
        // pointer. `dst >= 254` leaves room for the terminator.
        for _ in 0..64usize {
            if dst >= 254 {
                break;
            }
            let ch: u8 = bpf_probe_read_kernel(cur).map_err(|_| ())?;
            out[dst] = if ch.is_ascii_uppercase() { ch + 32 } else { ch };
            dst += 1;
            cur = cur.add(1);
        }

        // Skip any label bytes that did not fit in `out`.
        if label_len > 64 {
            break;
        }
    }

    if dst < 256 {
        out[dst] = 0;
    }
    Ok(())
}

// Host-target `cargo check` (rust-analyzer) links std, which already provides
// `panic_impl`; providing ours too is a hard "duplicate lang item" error there.
// Only define it for the actual eBPF target, where it is required.
#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
