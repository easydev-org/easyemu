//! CPU model + CPUID construction (extracted from lib.rs). Presenting a CLOSED, declared CPU model
//! (qemu's Skylake-Client-v4) rather than the host passthrough is what keeps guest bugs deterministic
//! and host-independent. The KVM PV timing leaf (0x40000010) is what lets a split-irqchip guest learn
//! the exact TSC rate without an in-kernel PIT to calibrate against.

use kvm_bindings::kvm_cpuid_entry2;

pub(crate) fn add_tsc_timing_leaf(entries: &mut Vec<kvm_bindings::kvm_cpuid_entry2>, tsc_khz: u32) {
    let mut found = false;
    for e in entries.iter_mut() {
        if e.function == 0x4000_0010 && e.index == 0 {
            e.eax = tsc_khz;
            e.ebx = 1_000_000; // KVM's hardcoded 1GHz APIC bus (APIC_BUS_CYCLE_NS = 1ns)
            e.ecx = 0;
            e.edx = 0;
            found = true;
        }
    }
    if !found {
        let mut e: kvm_bindings::kvm_cpuid_entry2 = Default::default();
        e.function = 0x4000_0010;
        e.index = 0;
        e.eax = tsc_khz;
        e.ebx = 1_000_000;
        entries.push(e);
    }
    for e in entries.iter_mut() {
        if e.function == 0x4000_0000 && e.index == 0 && e.eax < 0x4000_0010 {
            e.eax = 0x4000_0010;
        }
    }
}

fn apply_cpu_model(entries: &mut [kvm_bindings::kvm_cpuid_entry2], tsc_deadline: bool) {
    apply_cpu_model_n(entries, tsc_deadline, 0, 1, 0)
}

/// `apply_cpu_model` with SMP topology: `apic_id` is this vCPU's x2APIC id, `ncpus` the total logical
/// processors. Leaf 0x0B/0x1F must report every CPU's real x2APIC id or the guest computes all APs' ids
/// as 0 (colliding with the BSP) and IPIs misroute — which deadlocks SMP bring-up.
/// `tsc_khz` is the vCPU's real KVM TSC frequency (0 if unknown): leaf 0x15/0x16 must report it so a
/// guest that derives its TSC rate from CPUID (no in-kernel PIT to calibrate — split-irqchip) arms its
/// TSC-deadline against the true frequency instead of a fictional one.
pub(crate) fn apply_cpu_model_n(
    entries: &mut [kvm_bindings::kvm_cpuid_entry2],
    tsc_deadline: bool,
    apic_id: u32,
    ncpus: u32,
    tsc_khz: u32,
) {
    const KVM_CPUID_SIGNATURE: u32 = 0x4000_0000;
    const KVM_CPUID_FEATURES: u32 = 0x4000_0001;
    // = FIXED Skylake-Client-v4 CPU MODEL (qemu target/i386/cpu.c, version 4) ==============
    // We do NOT pass the host CPU through. The host reports 128 logical processors and a cache /
    // topology that NetBSD's x86_cpu_topology() turns into a divide-by-zero (a triple fault we
    // measured at its `div %ecx`). We present a stable, well-defined Skylake-Client-v4 with a
    // SINGLE vCPU topology, which is what this VMM actually runs. Feature bits are masked to the
    // qemu model's set (v4 = IBRS + XSAVES, no TSX), so a guest sees exactly one known CPU.
    //
    // A KVM guest must still only advertise features KVM can actually emulate, so we start from
    // the host-supported CPUID and AND the model bits with what KVM left enabled. The identity,
    // topology and hypervisor leaves are set explicitly.
    let mut have_sig = false;
    let mut have_max = false;
    let mut have_ext_max = false;
    let mut have_tsc_leaf = false;
    // = MODEL BOUNDS + HOST-LEAK GUARD ====================================================
    // A Skylake-Client implements basic leaves up to 0x16 and extended leaves up to 0x80000008.
    // The KVM "supported CPUID" set mirrors the HOST, which may expose leaves ABOVE these bounds
    // (a newer host CPU). Passing such a leaf through would advertise a feature this model does
    // not claim - exactly how the LA57 (leaf 7 ECX bit16) leak happened. So any leaf outside the
    // declared bounds is zeroed, except the KVM hypervisor range 0x40000000..0x400000FF (kvm-clock
    // and friends) which KVM owns. This makes "the model is a closed set" an invariant.
    const MAX_BASIC_LEAF: u32 = 0x16;
    const MAX_EXT_LEAF: u32 = 0x8000_0008;
    // NOTE: leaf 0xD (XSAVE) is intentionally NOT overridden - it describes the vCPU's real FPU
    // state layout and must stay exactly consistent with the XSAVE area KVM actually uses. MEASURED:
    // hand-writing 0xD (EBX=0x340) caused Linux "XSAVE consistency problem: size 576 != 832" and
    // disabled XSAVE (which broke root-mount). KVM's supported-CPUID 0xD is self-consistent, so we
    // pass it through untouched; the leaf-7 feature mask still bounds which states a guest may use.
    let is_hv_leaf = |f: u32| (0x4000_0000..=0x4000_00FF).contains(&f);
    for e in entries.iter_mut() {
        let f = e.function;
        if !is_hv_leaf(f) && ((f > MAX_BASIC_LEAF && f < 0x8000_0000) || f > MAX_EXT_LEAF) {
            if e.eax | e.ebx | e.ecx | e.edx != 0 {
                tracing::warn!(
                    leaf = format!("{:#x}", f),
                    "zeroing CPUID leaf above the Skylake model bounds (host leak guard)"
                );
            }
            e.eax = 0;
            e.ebx = 0;
            e.ecx = 0;
            e.edx = 0;
            continue;
        }
        match e.function {
            // LEAF 0xD (XSAVE): pass KVM's layout through (it must match the real XSAVE area), BUT mask
            // subleaf 1 (EAX = supported XCR0 bits / feature bitmap) to drop XSAVES (bit3). qemu's
            // Skylake-Client model reports XSAVE Features=0x7 (XSAVEOPT|XSAVEC|XINUSE); the raw host
            // (Xeon Ice Lake) reports 0xf (+XSAVES). FreeBSD sees XSAVES and uses the supervisor
            // XSAVES/XRSTORS path, which faults (#UD -> SIGILL) because our vCPU's XCR0/XSS config does
            // not actually enable it. MEASURED: every early rc binary (kenv, sysctl, dumpon) exited on
            // signal 4 with the host's 0xf; qemu with the masked 0x7 boots to login on the same disk.
            0xd if e.index == 1 => {
                if std::env::var_os("EASYEMU_RAW_XSAVE").is_none() {
                    e.eax &= !(1 << 3); // clear XSAVES
                }
            }
            // LEAF 0xA (ARCHITECTURAL PERFORMANCE MONITORING): zero it so the guest does not think it
            // has a PMU. MEASURED (macOS XNU): with leaf 0xA passed through from the host (which has
            // perfmon), XNU issues RDPMC, but KVM is not actually delivering PMU counters (no
            // KVM_CAP_PMU/enable_pmu), so EVERY RDPMC is a VM exit that we do not handle -> the vCPU
            // re-runs the same RDPMC forever (kvm_exit trace: reason RDPMC rip 0x...74c6cb repeated),
            // which is the real 'waiting for root device' spin. Zeroing arch-perfmon makes XNU use its
            // TSC/HPET clocksource path instead (as qemu does without a PMU). EASYEMU_RAW_PMU keeps the
            // host value for A/B.
            0xa if e.index == 0 => {
                if std::env::var_os("EASYEMU_RAW_PMU").is_none() {
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                }
            }
            // Leaf 0xD subleaf 0: EDX:EAX = XCR0 bits the CPU supports (x87/SSE/AVX/AVX-512/...). The
            // Xeon host advertises AVX-512 state (opmask/ZMM/etc) beyond what our XCR0=0x7 actually
            // backs, so a UEFI app (e.g. NetBSD's bootx64.efi) that enables those in XCR0 and then runs
            // XSAVE/XRSTOR faults #UD. Clamp to exactly x87|SSE|AVX (bits 0,1,2), matching XCR0=0x7.
            0xd if e.index == 0 => {
                if std::env::var_os("EASYEMU_RAW_XSAVE").is_none() {
                    e.eax &= 0x7; // supported XCR0 low: x87|SSE|AVX only
                    e.edx = 0;    // high XCR0 bits (incl. AVX-512) unsupported
                }
            }
            0x0 => {
                have_max = true;
                // max basic leaf = 0xd (Skylake); vendor "GenuineIntel".
                e.eax = 0x16;
                e.ebx = 0x756e_6547; // "Genu"
                e.ecx = 0x6c65_746e; // "ntel"
                e.edx = 0x4965_6e69; // "ineI"
            }
            0x1 => {
                // EAX: stepping=3, model=0xE (extended), family=6, proc type=0.  -> 0x000506e3
                e.eax = 0x0005_06e3;
                // EBX: brand=0, CLFLUSH=8, logical processors = ncpus (bits 23:16), initial APIC
                // id = this vCPU (bits 31:24). MEASURED: hardcoding logical=1/APIC=0 while leaf 0xB
                // reports ncpus CPUs makes the SMP kernel see an inconsistent topology and wedge
                // during secondary bringup; the two leaves must agree.
                e.ebx = 0x0000_0800 | ((ncpus.max(1) & 0xff) << 16) | ((apic_id & 0xff) << 24);
                // ECX: Skylake-Client set, AND'd with KVM's, plus OSXSAVE + (gated) TSC_DEADLINE.
                let mut model_ecx: u32 = 0x7ffa_3203 & !(if tsc_deadline { 0 } else { 1 << 24 });
                // DIAG: EASYEMU_NO_AVX2 also clears AVX(28)/FMA(12)/F16C(29)/XSAVE(26)/OSXSAVE(27)
                // to drop the guest to an SSE2 baseline, testing whether the early-rc SIGILLs are
                // AVX/YMM-state related (KVM XCR0/leaf-0xD mismatch under our Skylake model).
                if std::env::var_os("EASYEMU_NO_AVX2").is_some() {
                    model_ecx &= !((1 << 28) | (1 << 12) | (1 << 29) | (1 << 26) | (1 << 27));
                }
                e.ecx = (e.ecx & model_ecx) | (1 << 31) /* hypervisor present */;
                if tsc_deadline {
                    e.ecx |= 1 << 24;
                }
                // EDX: Skylake-Client set, AND'd with KVM's.
                e.edx &= 0x078b_fbff;
            }
            0x4 => {
                // Deterministic cache topology. MEASURED: NetBSD's x86_cpu_topology() reads
                // EAX[31:26] ("maximum addressable IDs for logical processors sharing this cache
                // - 1") and EAX[25:14] ("logical processors sharing this cache - 1"); the host's
                // 32-core values (0x3f / >0) made it compute a zero divisor and triple-fault in
                // `div`. Present every cache as shared by ONE logical processor (both fields 0)
                // so a single-vCPU guest derives a topology of exactly 1. Clear EAX entirely for
                // the terminating subleaf (cache type 0).
                if e.eax & 0x1f == 0 {
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                } else {
                    e.eax &= 0x0000_3fff; // keep type[4:0], level[7:5], self-init[8], fully-assoc[9], 0x3fff reserved bits 13:10; zero 31:14
                }
            }
            0x15 => {
                have_tsc_leaf = true;
                // TSC/crystal ratio: TSC_MHz = crystal_MHz * EBX / EAX. Report the vCPU's REAL TSC
                // frequency (tsc_khz) when known, because in split-irqchip there is no in-kernel PIT to
                // calibrate against, so the guest derives its TSC rate from THIS leaf. A wrong value
                // makes every TSC-deadline arm late and the idle vCPU never wakes. With crystal=1 MHz,
                // EAX=1, EBX=tsc_khz/1000 (= TSC MHz). Fall back to the old 24/2/192 (2304 MHz).
                if tsc_khz > 0 {
                    e.eax = 1; // denominator
                    e.ebx = tsc_khz / 1000; // numerator: crystal(1MHz) * ebx = TSC MHz
                    e.ecx = 1; // crystal MHz
                    e.edx = 0;
                } else {
                    e.eax = 2; // denominator
                    e.ebx = 192; // numerator -> 24MHz * 192/2 = 2304 MHz
                    e.ecx = 24; // nominal crystal MHz
                    e.edx = 0;
                }
            }
            0x16 => {
                // Processor frequency info: base/max/bus MHz. Report the real TSC MHz when known.
                let mhz = if tsc_khz > 0 { tsc_khz / 1000 } else { 2300 };
                e.eax = mhz; // base MHz
                e.ebx = mhz; // max MHz
                e.ecx = 100; // bus MHz
                e.edx = 0;
            }
            0x6 => {
                // Thermal & power leaf: qemu Skylake-Client sets CPUID_6_EAX_ARAT (bit 2, "always
                // running APIC timer"). This is what lets a guest print "TSC: P-state invariant" and
                // trust the LAPIC timer as a stable clocksource. Clear EBX/ECX/EDX (no digital thermal
                // sensor / power reporting modeled), matching the reference model.
                e.eax = 0x04; // ARAT
                e.ebx = 0;
                e.ecx = 0;
                e.edx = 0;
            }
            0x7 => {
                if e.index != 0 {
                    // Subleaves 1+ (SGX, etc.) are not part of this model; zero them.
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                    continue;
                }
                if e.index == 0 {
                    // EBX: Skylake-Client v4 (no HLE/RTM), AND'd with KVM's. DIAG: EASYEMU_NO_AVX2
                    // also clears AVX2(bit5)/BMI1(bit3)/BMI2(bit8) to test whether the guest's SIGILL
                    // in early rc binaries (kenv, dumpon) is due to an AVX2/BMI instruction faulting.
                    let mut mask = 0x001c_07a9u32;
                    if std::env::var_os("EASYEMU_NO_AVX2").is_some() {
                        mask &= !((1 << 5) | (1 << 3) | (1 << 8));
                    }
                    // DIAG: EASYEMU_NO_FSGSBASE clears FSGSBASE (bit0) — FreeBSD libc may use
                    // RDFSBASE/WRFSBASE for TLS; if the vCPU advertises it but KVM can't execute it,
                    // every dynamic binary faults with SIGILL.
                    if std::env::var_os("EASYEMU_NO_FSGSBASE").is_some() {
                        mask &= !(1 << 0);
                    }
                    // DIAG: EASYEMU_SAFE_CPU drops leaf7 EBX to 0 (no BMI/AVX2/SMEP/SMAP/INVPCID/
                    // RDSEED/ADX/FSGSBASE) to reach a baseline where a SIGILLing rc binary can be
                    // bisected against.
                    if std::env::var_os("EASYEMU_SAFE_CPU").is_some() {
                        mask = 0;
                    }
                    e.ebx &= mask;
                    // ECX/EDX: Skylake-Client has almost nothing here. MEASURED: the host's
                    // leaf 7 ECX carries LA57 (bit 16, 5-level paging), which a Skylake does NOT
                    // have. FreeBSD saw LA57, set CR4.LA57 and CR3 to a 5-level table, and KVM
                    // raised KVM_EXIT_INTERNAL_ERROR on the mode switch. Zero ECX/EDX so no guest
                    // believes in 5-level paging.
                    e.ecx = 0;
                    e.edx = 0;
                }
            }
            0xb | 0x1f => {
                // x2APIC topology. Model each vCPU as its own core with 1 SMT thread (qemu's default
                // topology for -smp N,cores=N,threads=1). Leaf 0xB semantics:
                //   subleaf 0 (level type 1 = SMT): ebx = threads per core = 1, shift = log2(1) = 0
                //   subleaf 1 (level type 2 = Core): ebx = total logical processors = ncpus, shift = 0
                // Previously subleaf 0 reported ebx=ncpus (i.e. "N threads per core"), which Linux
                // flagged as "[Firmware Bug]: CPUID leaf 0xb subleaf 0 has shift level 0 but N CPUs"
                // and patched up — qemu never emits this. edx = this vCPU's x2APIC id.
                if e.index == 0 {
                    e.eax = 0; // shift 0 (1 thread/core)
                    e.ebx = 1; // logical processors at SMT level
                    e.ecx = (1 << 8) | 0; // level type = 1 (SMT)
                    e.edx = apic_id; // this vCPU's x2APIC id
                } else if e.index == 1 && ncpus > 1 {
                    e.eax = 0;
                    e.ebx = ncpus.max(1); // logical processors at Core level
                    e.ecx = (2 << 8) | 0; // level type = 2 (Core)
                    e.edx = apic_id;
                } else {
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                }
            }
            KVM_CPUID_SIGNATURE => {
                have_sig = true;
                if e.eax < KVM_CPUID_FEATURES {
                    e.eax = KVM_CPUID_FEATURES;
                }
            }
            KVM_CPUID_FEATURES => {
                e.eax |= (1 << 0) | (1 << 3) | (1 << 24);
                // KVM_FEATURE_PV_SEND_IPI (bit 11) / PV_SEND_IPI_NOPV (bit 17): the guest then sends
                // IPIs via KVM's paravirt MSR instead of the LAPIC ICR. If our MSR plumbing mishandles
                // that, the AP never sees the IPI ("Watchdog remote CPU 1 read timed out"). Gate it off
                // to test falling back to the plain ICR path.
                // DIAGNOSTIC (debug builds only): disable PV IPI with EASYEMU_NO_PV_IPI.
                #[cfg(debug_assertions)]
                let no_pv_ipi = std::env::var("EASYEMU_NO_PV_IPI").is_ok();
                #[cfg(not(debug_assertions))]
                let no_pv_ipi = false;
                if no_pv_ipi {
                    e.eax &= !(1 << 11) & !(1 << 17);
                }
            }
            0x8000_0000 => {
                have_ext_max = true;
                e.eax = 0x8000_0008;
            }
            0x8000_0001 => {
                // EDX: LM | RDTSCP | NX | SYSCALL (AND'd with KVM's).
                e.edx &= 0x2810_0800;
                // ECX: ABM | LAHF_LM | 3DNOWPREFETCH (AND'd with KVM's).
                e.ecx &= 0x0000_0121;
            }
            0x8000_0005 | 0x8000_0006 | 0x8000_0007 => {
                // AMD-style L1/L2/L3 cache + TLB (0x80000005/06) and APM (0x80000007). These are AMD
                // leaves; a Skylake-Client does not define them with the host's values. Passing the
                // host's through would advertise the HOST's cache/TLB geometry (often an AMD or a
                // different core) under an Intel Skylake identity - the same class of inconsistency
                // as the LA57 leak. Zero them so the model is self-consistent; guests that need cache
                // geometry use leaf 4 (deterministic cache), which we model.
                e.eax = 0;
                e.ebx = 0;
                e.ecx = 0;
                // EDX = features. Only leaf 0x80000007 defines EDX (APM); its bit 8 = Invariant TSC.
                // FreeBSD's lapic refuses the TSC-deadline timer unless the TSC is invariant; without
                // it FreeBSD falls back to periodic/one-shot LAPIC, whose interrupt did not reach the
                // idle (HLT) vCPU on this split-irqchip VMM. Leaps 0x80000005/06 (cache/TLB) keep EDX=0.
                e.edx = if e.function == 0x8000_0007 { 1 << 8 } else { 0 };
            }
            0x8000_0008 => {
                // phys addr bits = 39, virt = 48, single core (NC=0, no threads).
                e.eax = (48 << 8) | 39;
                e.ecx = 0;
            }
            0x8000_001e => {
                // AMD topology leaf: not an Intel CPU -> all zero (core id 0).
                e.eax = 0;
                e.ebx = 0;
                e.ecx = 0;
                e.edx = 0;
            }
            _ => {}
        }
    }
    if !have_max {
        tracing::warn!("CPUID leaf 0 missing; CPU model may be incomplete");
    }
    if !have_ext_max {
        tracing::warn!("CPUID ext leaf 0x80000000 missing");
    }
    if !have_sig {
        tracing::warn!("KVM signature CPUID leaf missing; kvm-clock may not arm");
    }
    if !have_tsc_leaf {
        // The model cannot synthesize leaves the host does not expose; if this fires, a guest that
        // derives its TSC rate from CPUID 0x15/0x16 (FreeBSD) will misbehave. Observability, not a
        // silent gap.
        tracing::warn!("host CPUID lacks leaf 0x15 (TSC); FreeBSD may panic 'TSC not initialized'");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // ---- CPU model contract (qemu Skylake-Client-v4) ----------------------------------------
    // These pin the model against qemu target/i386/cpu.c so a regression in the CPUID transform is a
    // red test, not a guest-specific runtime discovery.

    fn ent(
        f: u32,
        i: u32,
        eax: u32,
        ebx: u32,
        ecx: u32,
        edx: u32,
    ) -> kvm_bindings::kvm_cpuid_entry2 {
        kvm_bindings::kvm_cpuid_entry2 {
            function: f,
            index: i,
            flags: 0,
            eax,
            ebx,
            ecx,
            edx,
            padding: [0; 3],
        }
    }
    fn find(
        es: &[kvm_bindings::kvm_cpuid_entry2],
        f: u32,
        i: u32,
    ) -> kvm_bindings::kvm_cpuid_entry2 {
        *es.iter()
            .find(|e| e.function == f && e.index == i)
            .expect("leaf present")
    }

    fn host_like() -> Vec<kvm_bindings::kvm_cpuid_entry2> {
        // A host that reports LA57, a 32-core topology, and leaves above the model.
        vec![
            ent(0x0, 0, 0x1f, 0x756e6547, 0x6c65746e, 0x49656e69),
            ent(0x1, 0, 0x000a0655, 0x80080000, 0x7ffafbff, 0xbfebfbff),
            ent(0x4, 0, 0xfc004121, 0x02c0003f, 0x0000003f, 0),
            ent(0x6, 0, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff),
            ent(
                0x7, 0, 0x00000000, 0xffffffff, 0x00000010, /*LA57*/
                0xffffffff,
            ),
            ent(0x7, 1, 0x00000001, 0, 0, 0), // SGX subleaf
            ent(0xb, 0, 0x10, 0x7f, 0x00000101, 0x0),
            ent(0x1f, 0, 0x10, 0x7f, 0x00000101, 0x0),
            // KVM exposes the TSC leaves on this host (FreeBSD read them); the fixture includes them.
            ent(0x15, 0, 0x02, 0x00c0, 0x18, 0x0),
            ent(0x16, 0, 0x08fc, 0x08fc, 0x64, 0x0),
            ent(0x80000000, 0, 0x8000001f, 0, 0, 0),
            ent(
                0x80000005, 0, 0x11111111, 0x22222222, 0x33333333, 0x44444444,
            ),
            ent(
                0x80000006, 0, 0x55555555, 0x66666666, 0x77777777, 0x88888888,
            ),
            ent(
                0x80000007, 0, 0x99999999, 0xaaaaaaaa, 0xbbbbbbbb, 0xcccccccc,
            ),
            ent(0x80000008, 0, 0x00003030, 0, 0, 0),
            ent(0x8000001e, 0, 1, 2, 3, 4),
            ent(0x40000000, 0, 0x40000001, 0, 0, 0), // KVM signature
            ent(0x40000001, 0, 0, 0, 0, 0),          // KVM features
            // A leaf ABOVE the model bounds that the host might expose (must be zeroed).
            ent(0x1a, 0, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef),
            ent(0x80000020, 0, 9, 9, 9, 9),
        ]
    }

    #[test]
    fn cpu_model_identity_is_skylake_client_v4() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l1 = find(&es, 1, 0);
        assert_eq!(l1.eax, 0x0005_06e3, "family6/model0x5e/stepping3");
        // EBX: logical processors = 1, initial APIC id = 0.
        assert_eq!((l1.ebx >> 16) & 0xff, 1, "1 logical processor");
        assert_eq!((l1.ebx >> 24) & 0xff, 0, "APIC id 0");
    }

    #[test]
    fn cpu_model_max_leaf_is_0x16() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        assert_eq!(find(&es, 0x0, 0).eax, 0x16);
    }

    #[test]
    fn cpu_model_zeroes_la57_and_leaf7_upper() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l7 = find(&es, 7, 0);
        assert_eq!(l7.ecx & (1 << 16), 0, "LA57 must be cleared");
        assert_eq!(l7.ecx, 0, "leaf7 ECX fully zeroed");
        assert_eq!(l7.edx, 0, "leaf7 EDX fully zeroed");
        // EBX masked to the Skylake v4 set (no HLE bit4 / RTM bit11).
        assert_eq!(l7.ebx & (1 << 4), 0, "no HLE");
        assert_eq!(l7.ebx & (1 << 11), 0, "no RTM");
        // subleaf 1 (SGX) zeroed.
        let l7s1 = find(&es, 7, 1);
        assert_eq!(l7s1.eax | l7s1.ebx | l7s1.ecx | l7s1.edx, 0);
    }

    #[test]
    fn cpu_model_topology_is_single_cpu() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        // leaf 4: sharing fields zero (one logical processor per cache).
        let l4 = find(&es, 4, 0);
        assert_eq!((l4.eax >> 14) & 0xfff, 0, "sharing-1 = 0");
        assert_eq!((l4.eax >> 26) & 0x3f, 0, "cores-1 = 0");
        // leaf 0xb/0x1f: single level, 1 logical processor.
        let lb = find(&es, 0xb, 0);
        assert_eq!(lb.ebx, 1, "1 logical processor at the SMT level");
        // 0x80000008: NC=0 (no extra cores).
        let l8 = find(&es, 0x8000_0008, 0);
        assert_eq!(l8.ecx, 0, "NC=0");
        // AMD topology leaf zeroed.
        let l1e = find(&es, 0x8000_001e, 0);
        assert_eq!(l1e.eax | l1e.ebx | l1e.ecx | l1e.edx, 0);
    }

    #[test]
    fn cpu_model_supplies_tsc_leaves() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l15 = find(&es, 0x15, 0);
        assert!(
            l15.eax != 0 && l15.ebx != 0,
            "leaf 0x15 numerator/denominator present"
        );
        let l16 = find(&es, 0x16, 0);
        assert!(l16.eax != 0, "leaf 0x16 base MHz present");
    }

    #[test]
    fn cpu_model_host_leak_guard_zeroes_out_of_bounds() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        // 0x1a is within basic bounds? No - model max basic is 0x16, so 0x1a must be zeroed.
        let above = find(&es, 0x1a, 0);
        assert_eq!(
            above.eax | above.ebx | above.ecx | above.edx,
            0,
            "leaf above 0x16 zeroed"
        );
        // 0x80000020 is above ext max 0x80000008 -> zeroed.
        let ext = find(&es, 0x8000_0020, 0);
        assert_eq!(
            ext.eax | ext.ebx | ext.ecx | ext.edx,
            0,
            "ext leaf above 0x80000008 zeroed"
        );
        // KVM hypervisor leaves are preserved (still present / non-crashing).
        let _ = find(&es, 0x4000_0000, 0);
    }

    #[test]
    fn cpu_model_sets_arat_and_clears_thermal() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l6 = find(&es, 6, 0);
        assert_eq!(l6.eax & 0x04, 0x04, "ARAT (always-running APIC timer) set");
        assert_eq!(
            l6.ebx | l6.ecx | l6.edx,
            0,
            "no digital thermal / power fields"
        );
        assert_eq!(l6.eax, 0x04, "exactly ARAT, nothing else");
    }

    #[test]
    fn cpu_model_zeroes_amd_cache_leaves() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        for f in [0x8000_0005u32, 0x8000_0006] {
            let e = find(&es, f, 0);
            assert_eq!(
                e.eax | e.ebx | e.ecx | e.edx,
                0,
                "AMD cache leaf {f:#x} must be zeroed"
            );
        }
        // Leaf 0x80000007: all zero EXCEPT EDX bit8 = Invariant TSC (needed for FreeBSD's
        // TSC-deadline timer).
        let e7 = find(&es, 0x8000_0007, 0);
        assert_eq!(e7.eax | e7.ebx | e7.ecx, 0, "0x80000007 EAX/EBX/ECX zeroed");
        assert_eq!(e7.edx, 1 << 8, "0x80000007 EDX = InvariantTSC");
    }

    #[test]
    fn cpu_model_clears_tsc_deadline_when_unavailable() {
        let mut es = host_like();
        apply_cpu_model(&mut es, false); // cap unavailable
        let l1 = find(&es, 1, 0);
        assert_eq!(
            l1.ecx & (1 << 24),
            0,
            "TSC_DEADLINE bit must be clear when cap unavailable"
        );
        let mut es2 = host_like();
        apply_cpu_model(&mut es2, true);
        assert_ne!(find(&es2, 1, 0).ecx & (1 << 24), 0, "set when available");
    }

    #[test]
    fn tsc_timing_leaf_added_with_tsc_khz_and_bus() {
        let mut es = host_like();
        // The fixture's KVM signature leaf reports only 0x40000001.
        assert_eq!(find(&es, 0x4000_0000, 0).eax, 0x4000_0001);
        add_tsc_timing_leaf(&mut es, 2_700_000);
        // Leaf 0x40000010 exists with EAX=TSC kHz, EBX=APIC bus (1GHz).
        let t = find(&es, 0x4000_0010, 0);
        assert_eq!(t.eax, 2_700_000, "EAX = TSC kHz");
        assert_eq!(t.ebx, 1_000_000, "EBX = APIC bus 1GHz");
        // Signature max raised so the guest probes it.
        assert!(find(&es, 0x4000_0000, 0).eax >= 0x4000_0010);
        // Idempotent: a second call updates in place, does not duplicate.
        let before = es.len();
        add_tsc_timing_leaf(&mut es, 2_800_000);
        assert_eq!(es.len(), before, "no duplicate leaf");
        assert_eq!(find(&es, 0x4000_0010, 0).eax, 2_800_000, "updated in place");
    }
}
