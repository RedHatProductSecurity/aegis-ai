"""Kernel-specific LLM prompt rules and output checks.

This module provides:

- ``RULES_KERNEL_ADDENDUM`` — extra LLM prompt rules appended to the
  base rules when the CVE is a kernel component.
- ``check_kernel_output()`` — retry enforcement ensuring the LLM calls
  ``kernel_impact_tool`` for kernel CVEs.
"""

from __future__ import annotations

import logging

from aegis_ai import get_settings

logger = logging.getLogger(__name__)

KERNEL_COMPONENTS = {"kernel", "kernel-rt", "linux kernel", "linux_kernel"}


def is_kernel_component(components: list | str | None) -> bool:
    """Check if any component in the list indicates a Linux kernel flaw."""
    if not components:
        return False
    if isinstance(components, str):
        components = [components]
    return bool(
        {c.lower().strip() for c in components if isinstance(c, str)}
        & KERNEL_COMPONENTS
    )


# ---------------------------------------------------------------------------
# Kernel-specific addendum appended to _RULES_BASE for kernel CVEs.
#
# This is NOT a standalone prompt — it extends _RULES_BASE with kernel-
# specific output fields, metric guidance, and tool instructions.  All
# base rules (output format, metric selection, data quality, confidence,
# external_references_tool, etc.) come from _RULES_BASE.
# ---------------------------------------------------------------------------

RULES_KERNEL_ADDENDUM = """
                - Kernel-specific tools:
                    - If kernel_impact_tool is available, you MUST call it and use its classification of impact.  Then assign cvss3_vector such that cvss3_score matches the classified impact value.
                - Kernel-specific metric guidance:
                    - Network-facing kernel subsystems (network drivers, netfilter/nftables, Open vSwitch, VXLAN/GRE/Geneve tunnels, traffic control, SKB/packet processing): when the vulnerable code path processes or is reachable via network packets, use AV:A or AV:N — the attack vector reflects how the exploit is delivered, not the subsystem's location in the kernel source tree.
                    - Hardware-triggered kernel parsing: when the vulnerable parsing path is reachable through software interfaces (USB gadget, virtualized USB, programmatic input injection), use AV:L — the attack surface is local code processing, not physical manipulation.  When the only trigger is connecting a specific crafted physical device (e.g., a USB device matching a particular driver's vendor/product IDs), use AV:P.
                    - Use-after-free or race conditions: when the advisory or existing CVSS vectors from authoritative issuers (RH, CVEOrg) indicate C:H/I:H, do not downgrade to C:N/I:N — UAF primitives in kernel subsystems (networking, filesystems, device drivers) provide controlled memory access that enables privilege escalation or data disclosure, even when the advisory does not explicitly say "privilege escalation."  Conversely, when no issuer vector sets C:H/I:H and the crash trace shows only a read-after-free or an uncontrolled panic with no attacker-controlled write primitive, prefer C:N/I:N/A:H — not every UAF yields a usable exploitation primitive.
                    - Use-after-free via plain kfree() without RCU grace period: when a kernel object is freed with kfree() (not kfree_rcu()) while concurrent readers on other CPUs still access it through RCU-protected paths, the freed memory can be reallocated and filled with attacker-controlled content before the dangling pointer is dereferenced.  This is a heap-reuse primitive — do not limit the assessment to the immediate code path's apparent behavior (e.g., "only reads socket options to build a SYN-ACK").  The freed slab can be reclaimed by attacker-controlled allocations of the same size (socket buffers, netlink messages, BPF maps), turning the stale pointer into a read/write of attacker-controlled kernel memory.  Use C:H/I:H for this pattern even when no authoritative CVSS vectors exist yet, unless the freed object is in an isolated slab cache that cannot be reclaimed by attacker-controlled allocations.
                    - Race conditions where the attacker controls both racing paths (e.g., concurrent socket bind and sendmsg from userspace, parallel ioctls, cooperating threads, concurrent network packets such as multiple SYN or SYN-ACK retransmits targeting the same listener): use AC:L — the attacker can reliably trigger the race window through normal API calls or normal network traffic without specialized conditions.  Do not use AC:H merely because the race spans multiple CPUs or involves precise timing — what matters is whether the attacker controls the inputs that create the concurrency.
                    - Integer overflow or truncation bypassing size/limit checks (e.g., 32-bit arithmetic on a value later used as a 64-bit page count or byte length): when the overflow causes a validation check to pass for inputs that should be rejected, the consequence is the guarded operation proceeding with an incorrect size — this typically enables oversized allocations, out-of-bounds access, or memory corruption.  Do not minimize the impact to "the check fails with -EINVAL" — analyze which branch the wrapped value takes: if it wraps to a smaller value, the limit check may pass, not fail.  When the description or advisory mentions memory corruption as a consequence, use C:H/I:H unless the corrupted region is provably unreachable from userspace.  Use AC:L when the overflow is deterministic for attacker-chosen input values — do not use AC:H merely because a module parameter or configuration value is involved in the calculation, unless the parameter genuinely requires administrator privileges to set and the default value is not vulnerable.
                    - Bluetooth sockets: L2CAP SOCK_SEQPACKET/SOCK_STREAM sockets and HCI raw-channel sockets can be opened by an unprivileged local user — use PR:L for local triggers through these paths.  Raw L2CAP sockets and privileged HCI operations (user/control/monitor channels, non-allowlisted HCI commands) require CAP_NET_RAW or CAP_NET_ADMIN in the init namespace — use PR:H when the vulnerable path needs them.  Use PR:N only when a remote device triggers the bug over the air (AV:A).
                    - Linux capabilities and user namespaces: capabilities such as CAP_NET_ADMIN, CAP_SYS_ADMIN, etc. do NOT automatically imply PR:H.  On RHEL-8+ and modern Linux, unprivileged user namespaces are enabled by default, allowing regular users to gain any capability within their own namespace (e.g. via unshare(CLONE_NEWUSER | CLONE_NEWNET)).  Use PR:L when the required capability can be obtained via user namespaces — this applies to netfilter/nftables, Open vSwitch netlink, network device configuration, and similar network-namespace-scoped operations.  For ordinary BPF syscall calls without a BPF token, capability checks occur in the root (init) namespace, so use PR:H when those privileges are required.  For token-supported BPF commands, evaluate the token's delegated command/type limits and perform the privilege assessment in the token's owning user namespace.
                    - Network filesystem worker races (e.g., oplock/lease break handlers, deferred close): when the trigger is normal file I/O on an already-mounted share, use PR:L — the attacker needs only ordinary file access, not mount privileges.
                    - OOB write with attacker-controlled data (e.g., malicious USB device, crafted packet): corrupting kernel structures that mediate user-visible state (fs metadata, security descriptors, memory mappings) compromises system integrity and can expose user-data — use I:H and name the control mechanism and target structures in the explanation.
                    - Cross-namespace network device control (missing or incorrect capability checks for tunnel changelink/newlink, netdevice configuration, routing across namespaces): do not treat "unauthorized changes to tunnel settings" as a low-impact configuration issue — controlling another namespace's tunnel endpoints or routing means the attacker can intercept all traffic (C:H), rewrite it in transit (I:H), and break connectivity at will (A:H).
                    - Process resource theft (pidfd_getfd, ptrace, /proc/pid/fd race windows): duplicated file descriptors inherit the original open mode, so the attacker gains the same read/write access the privileged process had — do not limit I to I:N based on a title or description that emphasizes "read" or "disclosure."  Assess C and I based on the FD's capabilities, not the advisory wording.
                    - Availability severity: use A:H when the flaw can cause a kernel crash/panic, complete service outage, a hang requiring reboot, or state corruption that fully breaks a subsystem (e.g. counter underflow wrapping to huge values, rendering a qdisc or scheduler unusable).  Kernel WARN_ON/BUG_ON triggered by attacker-controlled input (crafted USB devices, malicious packets) also qualifies as A:H — the warning indicates missing validation that can escalate to memory corruption or crashes.  For KVM bugs with S:U, assess availability against the guest VM, not the host — a guest crash or hang is A:H.  Use A:L when the effect is limited to degraded performance — packet drops from slightly miscalculated limits, reduced throughput, sporadic connection failures, or slow resource leaks (missing refcount puts, leaked memory on error paths, unreleased folios/pages) that accumulate gradually without an immediate crash or outage.
                    - Storage transport subsystems (NVMe-FC, NVMe-oF/TCP, iSCSI, SRP, Fibre Channel): these subsystems have code paths triggered by remote peers on the fabric or network — transport error completions, port-loss events (RSCN), link resets, fabric logout (LOGO/PRLO), and protocol-level error frames.  When the vulnerable code path is reached through such remote fabric/transport events (e.g., I/O error work items, controller teardown triggered by a lost connection, link-down handling), the attacker is the remote peer — use PR:N, because no credentials or privileges on the victim host are required.  Do not assign PR:H merely because the equivalent local administrative operation (e.g., manual controller deletion via sysfs) would require root — analyze which trigger actually reaches the vulnerable code and assess PR from the attacker's perspective on that path.
                    - Device-driver internal state corruption (GPU queues, doorbell mappings, IRQ routing tables, DMA descriptors): when the corrupted structures are internal to a driver or subsystem and there is no plausible path to user-visible data (files, memory mappings, security credentials), use I:L — the integrity impact is limited to the subsystem's own operation, not to user data.
                    - KVM / hypervisor vulnerabilities (shadow page tables, SPTEs, EPT/NPT, vCPU state, IOMMU mappings): these are kernel-managed structures that enforce memory isolation between host and guest — when a bug allows userspace (VMM/QEMU) or a guest to corrupt them, use S:C (Scope: Changed) because the impact crosses a security authority boundary (userspace→kernel or guest→host).  Do not reason that "the trigger is from host userspace therefore S:U" — the VMM process operates in userspace but the corrupted state lives in kernel space and mediates guest memory access.  When SPTE/page table corruption can break memory isolation (e.g., a stale shadow-present SPTE not zapped when switching to MMIO, or an incorrect mapping installed), the guest or VMM can read and write host memory through the stale mapping — use C:H/I:H even when the immediate symptom is a kernel WARN_ON; the warning signals a correctness violation whose security consequence is memory isolation bypass, not merely a crash.
            """


# ===========================================================================
# Output check (retry enforcement)
# ===========================================================================


def check_kernel_output(output, deps) -> str | None:
    """Accept when a classifier result is available (eagerly pre-computed or
    via tool call).  Retry only when neither source produced a result and the
    LLM has not yet attempted kernel_impact_tool."""
    use_clf = get_settings().use_kernel_classifier
    is_kernel = getattr(deps, "is_kernel_cve", False)

    if not (use_clf and is_kernel and hasattr(output, "cvss3_vector")):
        return None

    clf_result = getattr(deps, "classifier_result", None)
    if clf_result is not None:
        return None

    # The eager path already ran but produced no result (low confidence,
    # no patches, etc.).  Don't force the LLM to call the tool just to
    # get an error back.
    if getattr(deps, "classifier_attempted", False):
        return None

    attempts = getattr(deps, "classifier_attempts", 0)
    if attempts > 0:
        logger.info(
            f"[kernel_impact_tool] no classifier data returned for {output.cve_id}"
        )
        return None

    logger.warning(
        "kernel_impact_tool was not called for a kernel CVE; requesting retry"
    )
    return (
        "This is a Linux kernel CVE. You MUST call kernel_impact_tool "
        "to obtain patch-level analysis before producing your final answer."
    )
