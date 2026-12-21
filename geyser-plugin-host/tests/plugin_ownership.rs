#![cfg(feature = "agave-unstable-api")]

use {
    agave_geyser_plugin_host::{GeyserPluginHost, LoadedGeyserPlugin, load_plugin_from_config},
    agave_geyser_plugin_interface::geyser_plugin_interface::GeyserPlugin,
    std::{
        alloc::{GlobalAlloc, Layout, System},
        ptr,
        sync::atomic::{AtomicPtr, Ordering},
    },
};

// Delegate to System so even the old, incorrect host free is safe to observe.
// The validator uses jemalloc, where that free can fail much later at thread exit.
struct HostAllocator;
static WATCHED: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());

// SAFETY: Both operations forward the original pointer and layout unchanged.
unsafe impl GlobalAlloc for HostAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let allocation = unsafe { System.alloc(layout) };
        // After the library frees its instance, an unrelated host allocation
        // can reuse that address before unload returns.
        if !allocation.is_null() {
            let _ = WATCHED.compare_exchange(
                allocation,
                ptr::null_mut(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        allocation
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = WATCHED.compare_exchange(
            ptr,
            ptr::dangling_mut(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: HostAllocator = HostAllocator;

fn freed_by_host(plugin: LoadedGeyserPlugin, release: impl FnOnce(LoadedGeyserPlugin)) -> bool {
    let address = ptr::from_ref(&*plugin).cast::<u8>().cast_mut();
    WATCHED.store(address, Ordering::Relaxed);
    release(plugin);
    WATCHED.swap(ptr::null_mut(), Ordering::Relaxed) == ptr::dangling_mut()
}

fn freed_by_host_on_unload(host: &mut GeyserPluginHost, plugin: LoadedGeyserPlugin) -> bool {
    freed_by_host(plugin, |plugin| {
        host.push_plugin(plugin);
        host.unload();
    })
}

#[derive(Debug)]
struct Builtin(&'static str);

impl GeyserPlugin for Builtin {
    fn name(&self) -> &'static str {
        self.0
    }
}

#[test]
fn only_host_allocations_return_to_the_host_allocator() {
    let builtin = || LoadedGeyserPlugin::new_builtin(Box::new(Builtin("host")));
    let mut host = GeyserPluginHost::default();
    assert!(freed_by_host_on_unload(&mut host, builtin()));

    let library = std::env::current_exe()
        .unwrap()
        .with_file_name(libloading::library_filename(
            "agave_geyser_plugin_host_test_plugin",
        ));
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("plugin.json");
    std::fs::write(&config, serde_json::json!({"libpath": library}).to_string()).unwrap();
    // SAFETY: This fixture uses the default system allocator and has no background work.
    let load = || unsafe { load_plugin_from_config(&config) }.unwrap();
    let marker = config.with_extension("unloaded");

    // A duplicate name rejects the instance before on_load, without on_unload.
    let (rejected, _) = load();
    assert!(!freed_by_host(rejected, drop));
    assert!(!marker.exists());

    for with_builtin in [false, true] {
        if with_builtin {
            // Match validator shutdown order. Built-ins are registered and unloaded first.
            host.push_plugin(builtin());
        }
        let (mut plugin, path) = load();
        plugin.on_load(path, false).unwrap();
        assert!(!freed_by_host_on_unload(&mut host, plugin));
        assert!(marker.exists());
        std::fs::remove_file(&marker).unwrap();
    }
}
