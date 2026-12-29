use std::path::Path;

use sysinfo::{Disks, Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// The memory of the machine in bytes.
pub fn memory() -> u64 {
    System::new().map_or(0, |mut system| {
        system.refresh_memory();
        system.total_memory()
    })
}

/// The processor cores of the machine. A machine that does not say them gives the count of
/// its logical processors.
pub fn cores() -> usize {
    System::physical_core_count()
        .ok()
        .or_else(|| std::thread::available_parallelism().ok().map(usize::from))
        .unwrap_or(1)
}

/// The free bytes of the disk that holds `dir`. `None` when the machine names no disk for
/// the path.
pub fn free_space(dir: &Path) -> Option<u64> {
    let place = dir
        .ancestors()
        .find_map(|ancestor| ancestor.canonicalize().ok())?;
    let disks = Disks::new_with_refreshed_list().ok()?;
    disks
        .iter()
        .filter(|disk| place.starts_with(disk.mount_point()))
        .max_by_key(|disk| disk.mount_point().components().count())
        .map(sysinfo::Disk::available_space)
}

/// The memory in bytes that a process holds. `None` when the process is not there.
pub fn memory_of(pid: u32) -> Option<u64> {
    let pid = Pid::from_u32(pid);
    let mut system = System::new().ok()?;
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    system.process(pid).map(sysinfo::Process::memory)
}

#[cfg(test)]
mod tests {
    use super::{cores, free_space, memory, memory_of};

    #[test]
    fn this_machine_has_memory_and_a_core() {
        assert!(memory() > 0);
        assert!(cores() >= 1);
    }

    #[test]
    fn the_temporary_directory_has_a_disk_with_a_free_space() {
        let missing = std::env::temp_dir()
            .join("net-model-not-there")
            .join("deeper");

        assert!(free_space(&std::env::temp_dir()).is_some());
        assert_eq!(free_space(&missing), free_space(&std::env::temp_dir()));
    }

    #[test]
    fn this_process_holds_memory_and_a_process_that_is_not_there_holds_none() {
        assert!(memory_of(std::process::id()).is_some_and(|bytes| bytes > 0));
        assert_eq!(memory_of(u32::MAX - 7), None);
    }
}
