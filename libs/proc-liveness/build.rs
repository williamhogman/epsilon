include!("macos_libproc_abi_fallback.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=macos_libproc_abi_fallback.rs");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        return;
    }

    let out_dir =
        std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let rs_out = out_dir.join("macos_libproc_abi.rs");

    let host = std::env::var("HOST").unwrap_or_default();
    if !host.contains("apple-darwin") {
        // Cross-compiling for macOS from a non-macOS host: emit the deterministic static
        // Darwin LP64 (arm64/x86_64) libproc ABI table instead of trying to run a macOS binary.
        std::fs::write(&rs_out, MACOS_LIBPROC_ABI_FALLBACK)
            .expect("write static fallback macos_libproc_abi.rs");
        return;
    }

    let c_src = out_dir.join("probe_libproc.c");
    let bin_path = out_dir.join("probe_libproc");

    let probe_source = r#"
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <stddef.h>
#include <stdio.h>

#define EMIT_SIZE(name, ty) \
    printf("pub const EXPECTED_SIZE_" #name ": usize = %zu;\n", sizeof(ty))
#define EMIT_OFF(name, ty, field) \
    printf("pub const EXPECTED_OFFSET_" #name ": usize = %zu;\n", offsetof(ty, field))

int main(void) {
    EMIT_SIZE(PROC_BSDINFO, struct proc_bsdinfo);
    EMIT_OFF(PROC_BSDINFO_FLAGS, struct proc_bsdinfo, pbi_flags);
    EMIT_OFF(PROC_BSDINFO_STATUS, struct proc_bsdinfo, pbi_status);
    EMIT_OFF(PROC_BSDINFO_PID, struct proc_bsdinfo, pbi_pid);
    EMIT_OFF(PROC_BSDINFO_PPID, struct proc_bsdinfo, pbi_ppid);
    EMIT_OFF(PROC_BSDINFO_UID, struct proc_bsdinfo, pbi_uid);
    EMIT_OFF(PROC_BSDINFO_PGID, struct proc_bsdinfo, pbi_pgid);
    EMIT_OFF(PROC_BSDINFO_COMM, struct proc_bsdinfo, pbi_comm);
    EMIT_OFF(PROC_BSDINFO_START_TVSEC, struct proc_bsdinfo, pbi_start_tvsec);
    EMIT_OFF(PROC_BSDINFO_START_TVUSEC, struct proc_bsdinfo, pbi_start_tvusec);

    EMIT_SIZE(PROC_TASKINFO, struct proc_taskinfo);
    EMIT_OFF(PROC_TASKINFO_RESIDENT_SIZE, struct proc_taskinfo, pti_resident_size);
    EMIT_OFF(PROC_TASKINFO_TOTAL_USER, struct proc_taskinfo, pti_total_user);
    EMIT_OFF(PROC_TASKINFO_TOTAL_SYSTEM, struct proc_taskinfo, pti_total_system);
    EMIT_OFF(PROC_TASKINFO_FAULTS, struct proc_taskinfo, pti_faults);
    EMIT_OFF(PROC_TASKINFO_THREADNUM, struct proc_taskinfo, pti_threadnum);

    EMIT_SIZE(PROC_THREADINFO, struct proc_threadinfo);
    EMIT_OFF(PROC_THREADINFO_USER_TIME, struct proc_threadinfo, pth_user_time);
    EMIT_OFF(PROC_THREADINFO_SYSTEM_TIME, struct proc_threadinfo, pth_system_time);
    EMIT_OFF(PROC_THREADINFO_RUN_STATE, struct proc_threadinfo, pth_run_state);
    EMIT_OFF(PROC_THREADINFO_FLAGS, struct proc_threadinfo, pth_flags);

    EMIT_SIZE(RUSAGE_INFO_V4, struct rusage_info_v4);
    EMIT_OFF(RUSAGE_INFO_V4_USER_TIME, struct rusage_info_v4, ri_user_time);
    EMIT_OFF(RUSAGE_INFO_V4_SYSTEM_TIME, struct rusage_info_v4, ri_system_time);
    EMIT_OFF(RUSAGE_INFO_V4_CHILD_USER_TIME, struct rusage_info_v4, ri_child_user_time);
    EMIT_OFF(RUSAGE_INFO_V4_CHILD_SYSTEM_TIME, struct rusage_info_v4, ri_child_system_time);
    EMIT_OFF(RUSAGE_INFO_V4_DISKIO_READ, struct rusage_info_v4, ri_diskio_bytesread);
    EMIT_OFF(RUSAGE_INFO_V4_DISKIO_WRITE, struct rusage_info_v4, ri_diskio_byteswritten);

    EMIT_SIZE(PROC_FDINFO, struct proc_fdinfo);
    EMIT_OFF(PROC_FDINFO_FD, struct proc_fdinfo, proc_fd);
    EMIT_OFF(PROC_FDINFO_FDTYPE, struct proc_fdinfo, proc_fdtype);

    EMIT_SIZE(PIPE_FDINFO, struct pipe_fdinfo);
    EMIT_OFF(PIPE_FDINFO_HANDLE, struct pipe_fdinfo, pipeinfo.pipe_handle);
    EMIT_OFF(PIPE_FDINFO_PEERHANDLE, struct pipe_fdinfo, pipeinfo.pipe_peerhandle);

    EMIT_SIZE(SOCKET_FDINFO, struct socket_fdinfo);
    EMIT_OFF(SOCKET_FDINFO_FAMILY, struct socket_fdinfo, psi.soi_family);
    EMIT_OFF(SOCKET_FDINFO_KIND, struct socket_fdinfo, psi.soi_kind);
    EMIT_OFF(SOCKET_FDINFO_SOI_PCB, struct socket_fdinfo, psi.soi_pcb);
    EMIT_OFF(SOCKET_FDINFO_UNSI_CONN_PCB, struct socket_fdinfo, psi.soi_proto.pri_un.unsi_conn_pcb);
    EMIT_OFF(SOCKET_FDINFO_UNSI_CADDR, struct socket_fdinfo, psi.soi_proto.pri_un.unsi_caddr);
    EMIT_OFF(SOCKET_FDINFO_UNSI_CADDR_SUN_PATH, struct socket_fdinfo, psi.soi_proto.pri_un.unsi_caddr.ua_sun.sun_path);

    EMIT_SIZE(VNODE_FDINFOWITHPATH, struct vnode_fdinfowithpath);
    EMIT_OFF(VNODE_FDINFOWITHPATH_PATH, struct vnode_fdinfowithpath, pvip.vip_path);

    EMIT_SIZE(PROC_VNODEPATHINFO, struct proc_vnodepathinfo);
    EMIT_OFF(PROC_VNODEPATHINFO_CWD_PATH, struct proc_vnodepathinfo, pvi_cdir.vip_path);

    return 0;
}
"#;

    std::fs::write(&c_src, probe_source).expect("write probe_libproc.c");
    let cc = std::env::var("CC").unwrap_or_else(|_| "/usr/bin/cc".to_owned());
    let compile_status = std::process::Command::new(&cc)
        .arg("-O2")
        .arg(&c_src)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("invoke C compiler for macOS libproc ABI probe");
    assert!(
        compile_status.success(),
        "macOS libproc ABI probe failed to compile with '{cc}'"
    );

    let output = std::process::Command::new(&bin_path)
        .output()
        .expect("execute macOS libproc ABI probe");
    assert!(
        output.status.success(),
        "macOS libproc ABI probe execution failed"
    );

    std::fs::write(&rs_out, output.stdout).expect("write macos_libproc_abi.rs");
}
