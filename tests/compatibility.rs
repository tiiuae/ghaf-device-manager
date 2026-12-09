// SPDX-FileCopyrightText: 2026 TII (SSRC) and the Ghaf contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::VecDeque,
    ffi::OsStr,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Result, bail};
use async_trait::async_trait;
use ghaf_device_manager::{
    Action, CommandRunner, Config, DeviceManager, PciSelector, Response, Selector, UsbSelector,
    api,
    client::{Transport, request},
    crosvm::Output,
};
use serde_json::json;

#[derive(Debug)]
struct NoCommands;

#[async_trait]
impl CommandRunner for NoCommands {
    async fn run<I, A>(&self, _: &Path, args: I, _: Duration) -> Result<Output>
    where
        I: IntoIterator<Item = A> + Send,
        A: AsRef<OsStr> + Send,
    {
        let args = args
            .into_iter()
            .map(|arg| arg.as_ref().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        bail!("unexpected command: {args:?}")
    }
}

#[derive(Debug)]
struct ScriptedCommands {
    outputs: Mutex<VecDeque<Output>>,
}

#[async_trait]
impl CommandRunner for ScriptedCommands {
    async fn run<I, A>(&self, _: &Path, args: I, _: Duration) -> Result<Output>
    where
        I: IntoIterator<Item = A> + Send,
        A: AsRef<OsStr> + Send,
    {
        let args = args
            .into_iter()
            .map(|arg| arg.as_ref().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        self.outputs
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("unexpected command: {args:?}"))
    }
}

#[derive(Debug)]
struct RecordingCommands {
    outputs: Arc<Mutex<VecDeque<Output>>>,
    calls: Arc<Mutex<Vec<Vec<String>>>>,
}

#[async_trait]
impl CommandRunner for RecordingCommands {
    async fn run<I, A>(&self, _: &Path, args: I, _: Duration) -> Result<Output>
    where
        I: IntoIterator<Item = A> + Send,
        A: AsRef<OsStr> + Send,
    {
        let args = args
            .into_iter()
            .map(|arg| arg.as_ref().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        self.calls.lock().unwrap().push(args.clone());
        self.outputs
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("unexpected command: {args:?}"))
    }
}

fn write(path: impl AsRef<Path>, value: &str) {
    let path = path.as_ref();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value).unwrap();
}

fn usb_fixture(root: &Path) {
    let device = root.join("1-2.3");
    write(device.join("idVendor"), "046d\n");
    write(device.join("idProduct"), "c52b\n");
    write(device.join("busnum"), "1\n");
    write(device.join("devnum"), "4\n");
    write(device.join("manufacturer"), "Logitech\n");
    write(device.join("product"), "USB Receiver\n");
    write(device.join("removable"), "removable\n");
    write(device.join("bDeviceClass"), "00\n");
    write(device.join("bDeviceSubClass"), "00\n");
    write(device.join("bDeviceProtocol"), "00\n");
    let interface = root.join("1-2.3:1.0");
    write(interface.join("bInterfaceClass"), "03\n");
    write(interface.join("bInterfaceSubClass"), "01\n");
    write(interface.join("bInterfaceProtocol"), "02\n");
}

fn pci_fixture(root: &Path) {
    let device = root.join("0000:00:1f.3");
    write(device.join("vendor"), "0x8086\n");
    write(device.join("device"), "0x51ca\n");
    write(device.join("class"), "0x040100\n");
    write(device.join("subsystem_vendor"), "0x1028\n");
    write(device.join("subsystem_device"), "0x0b00\n");
    write(device.join("driver_override"), "");
    write(root.parent().unwrap().join("drivers_probe"), "");
}

fn shared_iommu_group_fixture(root: &Path) {
    let sibling = root.join("0000:00:1f.0");
    write(sibling.join("vendor"), "0x8086\n");
    write(sibling.join("device"), "0x5182\n");
    write(sibling.join("class"), "0x060100\n");
    write(sibling.join("subsystem_vendor"), "0x17aa\n");
    write(sibling.join("subsystem_device"), "0x2315\n");
    write(sibling.join("driver_override"), "");

    let group = root.parent().unwrap().join("kernel/iommu_groups/14");
    fs::create_dir_all(group.join("devices")).unwrap();
    for address in ["0000:00:1f.0", "0000:00:1f.3"] {
        symlink(&group, root.join(address).join("iommu_group")).unwrap();
        symlink(root.join(address), group.join("devices").join(address)).unwrap();
    }
}

fn config(state: &Path, socket: &Path, api_socket: Option<&Path>) -> Config {
    serde_json::from_value(json!({
        "usbPassthrough": [{
            "allowedVms": ["gui-vm", "admin-vm"],
            "tag": "input",
            "allow": [{"vendorId": "046d", "productId": "c52b"}]
        }],
        "pciPassthrough": [{
            "targetVm": "audio-vm",
            "tag": "audio",
            "allow": [{"address": "0000:00:1f.3"}]
        }],
        "vms": [
            {"name": "gui-vm", "type": "crosvm", "socket": socket},
            {"name": "admin-vm", "type": "crosvm", "socket": socket},
            {"name": "audio-vm", "type": "crosvm", "socket": socket}
        ],
        "general": {
            "persistency": true,
            "statePath": state,
            "api": {
                "transports": api_socket.map(|_| vec!["unix"]).unwrap_or_default(),
                "unixSocket": api_socket.unwrap_or_else(|| Path::new("/tmp/unused-vhotplug.sock")),
            }
        }
    }))
    .unwrap()
}

fn manager(dir: &tempfile::TempDir, api_socket: Option<&Path>) -> DeviceManager<NoCommands> {
    let usb = dir.path().join("sys/usb");
    let pci = dir.path().join("sys/pci/devices");
    usb_fixture(&usb);
    pci_fixture(&pci);
    DeviceManager::with_roots(
        config(
            &dir.path().join("state.json"),
            &dir.path().join("vm.sock"),
            api_socket,
        ),
        NoCommands,
        usb,
        pci,
    )
    .unwrap()
}

#[tokio::test]
async fn usb_list_preserves_widget_fields() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(&dir, None);
    let response = serde_json::to_value(
        api::handle(
            &manager,
            Action::UsbList {
                disconnected: None,
                tag: None,
            },
        )
        .await,
    )
    .unwrap();
    assert_eq!(response["result"], "ok");
    let device = &response["usb_devices"][0];
    assert_eq!(device["device_node"], "/dev/bus/usb/001/004");
    assert_eq!(device["product_name"], "USB Receiver");
    assert_eq!(device["allowed_vms"], json!(["gui-vm", "admin-vm"]));
    assert!(device["vm"].is_null());
    assert_eq!(device["portnum"], 2);
}

#[tokio::test]
async fn pci_list_preserves_cli_fields_and_tag_filter() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(&dir, None);
    let response = serde_json::to_value(
        api::handle(
            &manager,
            Action::PciList {
                disconnected: None,
                tag: Some("audio".to_owned()),
            },
        )
        .await,
    )
    .unwrap();
    let device = &response["pci_devices"][0];
    assert_eq!(device["address"], "0000:00:1f.3");
    assert_eq!(device["vid"], "8086");
    assert_eq!(device["did"], "51ca");
    assert_eq!(device["pci_class"], 4);
    assert_eq!(device["allowed_vms"], json!(["audio-vm"]));
}

#[tokio::test]
async fn protocol_returns_legacy_failure_shape() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(&dir, None);
    assert!(serde_json::from_value::<Action>(json!({})).is_err());
    assert!(serde_json::from_value::<Action>(json!({"action": "no_such_action"})).is_err());
    let response =
        serde_json::to_value(api::handle(&manager, Action::EnableNotifications).await).unwrap();
    assert_eq!(response, json!({"result": "ok"}));
}

#[tokio::test]
async fn reconciliation_defers_instead_of_failing_when_the_vm_is_not_running() {
    let dir = tempfile::tempdir().unwrap();
    // `manager()` never creates the control socket, so the VM is not running.
    let manager = manager(&dir, None);
    manager.reconcile().await.unwrap();
    assert!(manager.deferred());
}

#[tokio::test]
async fn reconciliation_still_fails_when_the_vm_is_running() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("sys/usb");
    let pci = dir.path().join("sys/pci/devices");
    let socket = dir.path().join("vm.sock");
    usb_fixture(&usb);
    pci_fixture(&pci);
    // Socket present, so a failing Crosvm call is a real error, not deferrable.
    write(&socket, "vm generation");
    let manager = DeviceManager::with_roots(
        config(&dir.path().join("state.json"), &socket, None),
        NoCommands,
        usb,
        pci,
    )
    .unwrap();
    assert!(manager.reconcile().await.is_err());
    assert!(!manager.deferred());
}

#[test]
fn vmm_args_include_crosvm_hotplug_contract() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(&dir, None);
    assert_eq!(
        manager.vmm_args("audio-vm", true).unwrap(),
        vec![
            "--vfio-isolate-hotplug",
            "--vfio",
            "/sys/bus/pci/devices/0000:00:1f.3,iommu=viommu,removable=true",
        ]
    );
    assert_eq!(
        fs::read_to_string(
            dir.path()
                .join("sys/pci/devices/0000:00:1f.3/driver_override")
        )
        .unwrap(),
        "vfio-pci"
    );
}

#[test]
fn vmm_args_include_all_requested_iommu_group_members() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("sys/usb");
    let pci = dir.path().join("sys/pci/devices");
    usb_fixture(&usb);
    pci_fixture(&pci);
    shared_iommu_group_fixture(&pci);
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.pci_passthrough[0]["pciIommuAddAll"] = json!(true);
    let manager = DeviceManager::with_roots(config, NoCommands, usb, pci).unwrap();

    assert_eq!(
        manager.vmm_args("audio-vm", true).unwrap(),
        vec![
            "--vfio-isolate-hotplug",
            "--vfio",
            "/sys/bus/pci/devices/0000:00:1f.0,iommu=viommu,removable=true",
            "--vfio",
            "/sys/bus/pci/devices/0000:00:1f.3,iommu=viommu,removable=true",
        ]
    );
}

#[tokio::test]
async fn unix_wire_protocol_is_newline_delimited_json() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let manager = Arc::new(manager(&dir, Some(&socket)));
    let server = tokio::spawn(api::serve(Arc::clone(&manager)));
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let response: Response = request(
        &Transport::Unix {
            path: socket.to_string_lossy().into_owned(),
        },
        &Action::UsbList {
            disconnected: None,
            tag: None,
        },
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    let response = serde_json::to_value(response).unwrap();
    assert_eq!(response["result"], "ok");
    assert_eq!(response["usb_devices"][0]["product_name"], "USB Receiver");
    let response: Response = request(
        &Transport::Unix {
            path: socket.to_string_lossy().into_owned(),
        },
        &Action::UsbRelease {
            vm: "gui-vm".into(),
        },
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    if dir.path().metadata().unwrap().uid() == 0 {
        assert!(matches!(response, Response::Ok { .. }));
    } else {
        assert!(
            matches!(response, Response::Failed { error } if error == "USB release requires host root")
        );
    }
    server.abort();
}

#[tokio::test]
async fn releasing_usb_detaches_ports_and_forgets_only_that_vms_selections() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let usb = root.join("sys/usb");
    usb_fixture(&usb);
    let state = root.join("state.json");
    let socket = root.join("vm.sock");
    write(&socket, "");
    write(&state, &json!({
        "selected_vms": { "usb-046d:c52b:None": "gui-vm", "unplugged": "gui-vm", "other": "admin-vm" },
        "crosvm_usb_ports": {
            "1-2.3": { "port": 3, "vm": "gui-vm", "socket_generation": "" },
            "absent": { "port": 4, "vm": "gui-vm", "socket_generation": "" },
            "other": { "port": 5, "vm": "admin-vm", "socket_generation": "" }
        }
    }).to_string());
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut config = config(&state, &socket, None);
    config.usb_passthrough.clear();
    let manager = DeviceManager::with_roots(
        config,
        RecordingCommands {
            outputs: Arc::new(Mutex::new(
                ["devices 3 046d c52b", "ok"]
                    .map(|output| Output {
                        status: 0,
                        stdout: output.into(),
                        stderr: String::new(),
                    })
                    .into(),
            )),
            calls: Arc::clone(&calls),
        },
        usb,
        root.join("sys/pci/devices"),
    )
    .unwrap();
    for _ in 0..2 {
        let response = api::handle(
            &manager,
            Action::UsbRelease {
                vm: "gui-vm".into(),
            },
        )
        .await;
        assert!(matches!(response, Response::Ok { .. }), "{response:?}");
    }
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(&calls[1][1..4], ["usb", "detach", "3"]);
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(state).unwrap()).unwrap();
    assert_eq!(saved["selected_vms"], json!({ "other": "admin-vm" }));
    assert_eq!(saved["crosvm_usb_ports"].as_object().unwrap().len(), 1);
    assert_eq!(saved["crosvm_usb_ports"]["other"]["vm"], "admin-vm");
}

#[tokio::test]
async fn api_socket_is_not_reachable_beyond_its_owner_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let manager = Arc::new(manager(&dir, Some(&socket)));
    let server = tokio::spawn(api::serve(Arc::clone(&manager)));
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mode = fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "unconfigured API socket must stay owner-only");
    server.abort();
}

#[test]
fn protocol_serialization_matches_previous_wire_shape() {
    assert_eq!(
        serde_json::to_value(Action::EnableNotifications).unwrap(),
        json!({"action": "enable_notifications"})
    );
    assert_eq!(
        serde_json::to_value(Action::UsbAttach {
            selector: UsbSelector::DeviceNode {
                device_node: "/dev/bus/usb/001/004".to_owned(),
            },
            vm: Some("gui-vm".to_owned()),
        })
        .unwrap(),
        json!({
            "action": "usb_attach",
            "device_node": "/dev/bus/usb/001/004",
            "vm": "gui-vm"
        })
    );
    assert_eq!(
        serde_json::to_value(Action::PciList {
            disconnected: Some(true),
            tag: Some("audio".to_owned()),
        })
        .unwrap(),
        json!({
            "action": "pci_list",
            "disconnected": true,
            "tag": "audio"
        })
    );
    assert_eq!(
        serde_json::to_value(Action::PciAttach {
            selector: PciSelector::Address {
                address: "0000:00:1f.3".to_owned(),
            },
            vm: None,
        })
        .unwrap(),
        json!({
            "action": "pci_attach",
            "address": "0000:00:1f.3",
            "vm": null
        })
    );
    assert_eq!(
        serde_json::to_value(Action::VmmArgs {
            vm: "audio-vm".to_owned(),
            qemu_bus_prefix: None,
            qemu_bus_start_index: Some(3),
            require_pci: true,
        })
        .unwrap(),
        json!({
            "action": "vmm_args",
            "vm": "audio-vm",
            "qemu_bus_prefix": null,
            "qemu_bus_start_index": 3,
            "require_pci": true
        })
    );
}

#[test]
fn qemu_vm_is_rejected() {
    let config: Config = serde_json::from_value(json!({
        "vms": [{"name": "gui-vm", "type": "qemu", "socket": "/run/qemu.sock"}]
    }))
    .unwrap();
    assert_eq!(
        config.validate().unwrap_err().to_string(),
        "ghaf-device-manager supports only Crosvm VMs"
    );
}

#[tokio::test]
async fn multi_vm_usb_requests_a_selection_without_running_crosvm() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(&dir, None);
    let mut notifications = manager.subscribe();
    manager.resume_usb(None).await.unwrap();
    let notification = notifications.recv().await.unwrap();
    assert_eq!(notification["event"], "usb_select_vm");
    assert_eq!(notification["allowed_vms"], json!(["gui-vm", "admin-vm"]));
    manager.resume_usb(None).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), notifications.recv())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn selected_usb_attach_completes_and_updates_legacy_list_fields() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("sys/usb");
    let pci = dir.path().join("sys/pci/devices");
    usb_fixture(&usb);
    pci_fixture(&pci);
    let manager = DeviceManager::with_roots(
        config(
            &dir.path().join("state.json"),
            &dir.path().join("vm.sock"),
            None,
        ),
        ScriptedCommands {
            outputs: Mutex::new(VecDeque::from([
                Output {
                    status: 0,
                    stdout: "devices".into(),
                    stderr: String::new(),
                },
                Output {
                    status: 0,
                    stdout: "devices".into(),
                    stderr: String::new(),
                },
                Output {
                    status: 0,
                    stdout: "ok 3".into(),
                    stderr: String::new(),
                },
            ])),
        },
        usb,
        pci,
    )
    .unwrap();
    let selector = Selector {
        vid: Some("046d".into()),
        pid: Some("c52b".into()),
        ..Default::default()
    };
    tokio::time::timeout(
        Duration::from_secs(1),
        manager.attach_usb(&selector, Some("gui-vm")),
    )
    .await
    .unwrap()
    .unwrap();
    let list = manager.usb_list(Some(false), None).await.unwrap();
    assert_eq!(list[0].vm.as_deref(), Some("gui-vm"));
    assert_eq!(
        fs::read_to_string(dir.path().join("state.json")).unwrap(),
        concat!(
            "{\n",
            "  \"selected_vms\": {\n",
            "    \"usb-046d:c52b:None\": \"gui-vm\"\n",
            "  },\n",
            "  \"disconnected_devices\": [],\n",
            "  \"crosvm_usb_ports\": {\n",
            "    \"1-2.3\": {\n",
            "      \"vm\": \"gui-vm\",\n",
            "      \"port\": 3,\n",
            "      \"socket_generation\": \"\",\n",
            "      \"vid\": \"046d\",\n",
            "      \"pid\": \"c52b\",\n",
            "      \"serial\": null\n",
            "    }\n",
            "  }\n",
            "}\n"
        )
    );
}

#[tokio::test]
async fn reconciliation_reuses_live_binding_and_replaces_it_for_a_new_socket() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("sys/usb");
    let pci = dir.path().join("sys/pci/devices");
    let state = dir.path().join("state.json");
    let socket = dir.path().join("vm.sock");
    usb_fixture(&usb);
    pci_fixture(&pci);
    write(&socket, "first generation");

    let mut config = config(&state, &socket, None);
    config.pci_passthrough.clear();
    config.usb_passthrough[0]["targetVm"] = json!("gui-vm");
    let outputs = Arc::new(Mutex::new(VecDeque::from([
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok 3".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices 3 046d c52b".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok 4".into(),
            stderr: String::new(),
        },
    ])));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let manager = DeviceManager::with_roots(
        config,
        RecordingCommands {
            outputs: Arc::clone(&outputs),
            calls: Arc::clone(&calls),
        },
        usb,
        pci,
    )
    .unwrap();
    let mut notifications = manager.subscribe();

    let (first, queued) = tokio::join!(manager.reconcile(), manager.reconcile());
    first.unwrap();
    queued.unwrap();
    let attach_calls = || {
        calls
            .lock()
            .unwrap()
            .iter()
            .filter(|args| args.windows(2).any(|pair| pair == ["usb", "attach"]))
            .count()
    };
    assert_eq!(attach_calls(), 1);
    let first_notifications =
        std::iter::from_fn(|| notifications.try_recv().ok()).collect::<Vec<_>>();
    assert_eq!(
        first_notifications
            .iter()
            .filter(|notification| notification["event"] == "usb_attached")
            .count(),
        1
    );
    let first_state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
    let first_binding = &first_state["crosvm_usb_ports"]["1-2.3"];
    assert_eq!(first_binding["port"], 3);
    assert_ne!(first_binding["socket_generation"], "");

    fs::rename(&socket, dir.path().join("old-vm.sock")).unwrap();
    write(&socket, "second generation");
    manager.reconcile().await.unwrap();

    assert_eq!(attach_calls(), 2);
    assert_eq!(notifications.recv().await.unwrap()["event"], "usb_attached");
    assert!(notifications.try_recv().is_err());
    assert!(outputs.lock().unwrap().is_empty());
    let second_state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
    let second_binding = &second_state["crosvm_usb_ports"]["1-2.3"];
    assert_eq!(second_binding["port"], 4);
    assert_ne!(
        second_binding["socket_generation"],
        first_binding["socket_generation"]
    );
}

#[tokio::test]
async fn reconciliation_detaches_replaced_usb_port_in_the_same_vm() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("sys/usb");
    let pci = dir.path().join("sys/pci/devices");
    let state = dir.path().join("state.json");
    let socket = dir.path().join("vm.sock");
    usb_fixture(&usb);
    pci_fixture(&pci);
    write(&socket, "one generation");

    let mut config = config(&state, &socket, None);
    config.pci_passthrough.clear();
    config.usb_passthrough[0]["targetVm"] = json!("gui-vm");
    let outputs = Arc::new(Mutex::new(VecDeque::from([
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok 3".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices 3 046d c52b".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices 3 046d c52b".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok 4".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok 3".into(),
            stderr: String::new(),
        },
    ])));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let manager = DeviceManager::with_roots(
        config,
        RecordingCommands {
            outputs: Arc::clone(&outputs),
            calls: Arc::clone(&calls),
        },
        usb.clone(),
        pci,
    )
    .unwrap();

    manager.reconcile().await.unwrap();
    write(usb.join("1-2.3/serial"), "000001\n");
    manager.reconcile().await.unwrap();

    let calls = calls.lock().unwrap();
    assert_eq!(
        calls
            .iter()
            .filter(|args| args.windows(2).any(|pair| pair == ["usb", "attach"]))
            .count(),
        2
    );
    assert!(calls.iter().any(|args| {
        args.windows(3)
            .any(|triple| triple == ["usb", "detach", "3"])
    }));
    assert!(outputs.lock().unwrap().is_empty());
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
    assert_eq!(state["crosvm_usb_ports"]["1-2.3"]["port"], 4);
    assert_eq!(state["crosvm_usb_ports"]["1-2.3"]["serial"], "000001");
}

#[tokio::test]
async fn reconciliation_detaches_usb_port_before_reattaching_a_reenumerated_device() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("sys/usb");
    let pci = dir.path().join("sys/pci/devices");
    let state = dir.path().join("state.json");
    let socket = dir.path().join("vm.sock");
    usb_fixture(&usb);
    pci_fixture(&pci);
    write(&socket, "one generation");

    let mut config = config(&state, &socket, None);
    config.pci_passthrough.clear();
    config.usb_passthrough[0]["targetVm"] = json!("gui-vm");
    let outputs = Arc::new(Mutex::new(VecDeque::from([
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok 3".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices 3 046d c52b".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok 3".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok 4".into(),
            stderr: String::new(),
        },
    ])));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let manager = DeviceManager::with_roots(
        config,
        RecordingCommands {
            outputs: Arc::clone(&outputs),
            calls: Arc::clone(&calls),
        },
        usb.clone(),
        pci,
    )
    .unwrap();

    manager.reconcile().await.unwrap();
    fs::remove_dir_all(usb.join("1-2.3")).unwrap();
    fs::remove_dir_all(usb.join("1-2.3:1.0")).unwrap();
    manager.reconcile().await.unwrap();
    usb_fixture(&usb);
    manager.reconcile().await.unwrap();

    let calls = calls.lock().unwrap();
    let usb_actions = calls
        .iter()
        .filter_map(|args| {
            args.windows(2)
                .find(|pair| pair[0] == "usb" && matches!(pair[1].as_str(), "attach" | "detach"))
                .map(|pair| pair[1].clone())
        })
        .collect::<Vec<_>>();
    assert_eq!(usb_actions, ["attach", "detach", "attach"]);
    assert!(outputs.lock().unwrap().is_empty());
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
    assert_eq!(state["crosvm_usb_ports"]["1-2.3"]["port"], 4);
}

#[tokio::test]
async fn reconciliation_does_not_repeat_unchanged_pci_attachment_notification() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("sys/usb");
    let pci = dir.path().join("sys/pci/devices");
    usb_fixture(&usb);
    pci_fixture(&pci);

    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_passthrough.clear();
    let outputs = Arc::new(Mutex::new(VecDeque::from([
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices /sys/bus/pci/devices/0000:00:1f.3".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices /sys/bus/pci/devices/0000:00:1f.3".into(),
            stderr: String::new(),
        },
    ])));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let manager = DeviceManager::with_roots(
        config,
        RecordingCommands {
            outputs: Arc::clone(&outputs),
            calls: Arc::clone(&calls),
        },
        usb,
        pci,
    )
    .unwrap();
    let mut notifications = manager.subscribe();

    manager.reconcile().await.unwrap();
    let first_notifications =
        std::iter::from_fn(|| notifications.try_recv().ok()).collect::<Vec<_>>();
    assert_eq!(
        first_notifications
            .iter()
            .filter(|notification| notification["event"] == "pci_attached")
            .count(),
        1
    );

    manager.reconcile().await.unwrap();

    assert!(notifications.try_recv().is_err());
    assert_eq!(
        calls
            .lock()
            .unwrap()
            .iter()
            .filter(|args| args.windows(2).any(|pair| pair == ["vfio", "add"]))
            .count(),
        1
    );
    assert!(outputs.lock().unwrap().is_empty());
}

fn gated_bus(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let bus = dir.path().join("sys/usb");
    usb_fixture(&bus.join("devices"));
    pci_fixture(&dir.path().join("sys/pci/devices"));
    write(bus.join("drivers_autoprobe"), "1");
    bus
}

fn bind(bus: &Path, name: &str, driver: &str) {
    let target = bus.join("drivers").join(driver);
    fs::create_dir_all(&target).unwrap();
    symlink(target, bus.join("devices").join(name).join("driver")).unwrap();
}

fn gated_manager(dir: &tempfile::TempDir, bus: &Path) -> DeviceManager<NoCommands> {
    DeviceManager::with_roots(
        config(
            &dir.path().join("state.json"),
            &dir.path().join("vm.sock"),
            None,
        ),
        NoCommands,
        bus.join("devices"),
        dir.path().join("sys/pci/devices"),
    )
    .unwrap()
}

#[tokio::test]
async fn host_drivers_bind_only_to_usb_devices_that_no_rule_routes() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    // The routed device arrived before the daemon, so a host driver holds it.
    bind(&bus, "1-2.3:1.0", "uas");
    let other = usb.join("1-4");
    write(other.join("idVendor"), "1234\n");
    write(other.join("idProduct"), "5678\n");
    write(other.join("busnum"), "1\n");
    write(other.join("devnum"), "5\n");
    write(usb.join("1-4:1.0/bInterfaceClass"), "08\n");
    let manager = gated_manager(&dir, &bus);

    manager.reconcile().await.unwrap();

    assert_eq!(
        fs::read_to_string(bus.join("drivers/uas/unbind")).unwrap(),
        "1-2.3:1.0"
    );
    assert_eq!(
        fs::read_to_string(bus.join("drivers_probe")).unwrap(),
        "1-4:1.0"
    );
}

#[tokio::test]
async fn a_new_usb_bus_gets_its_root_hub_interface_probed() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let root = usb.join("usb2");
    write(root.join("idVendor"), "1d6b\n");
    write(root.join("idProduct"), "0003\n");
    write(root.join("busnum"), "2\n");
    write(root.join("devnum"), "1\n");
    write(usb.join("2-0:1.0/bInterfaceClass"), "09\n");
    let manager = gated_manager(&dir, &bus);

    manager.reconcile().await.unwrap();

    assert_eq!(
        fs::read_to_string(bus.join("drivers_probe")).unwrap(),
        "2-0:1.0"
    );
}

/// A manager wired to the gated bus with `outputs` scripted for crosvm.
fn scripted_gated_manager(
    dir: &tempfile::TempDir,
    bus: &Path,
    outputs: VecDeque<Output>,
) -> DeviceManager<ScriptedCommands> {
    DeviceManager::with_roots(
        config(
            &dir.path().join("state.json"),
            &dir.path().join("vm.sock"),
            None,
        ),
        ScriptedCommands {
            outputs: Mutex::new(outputs),
        },
        bus.join("devices"),
        dir.path().join("sys/pci/devices"),
    )
    .unwrap()
}

fn crosvm_attach_outputs() -> VecDeque<Output> {
    VecDeque::from([
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "devices".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok 3".into(),
            stderr: String::new(),
        },
    ])
}

#[tokio::test]
async fn reopening_the_gate_hands_unheld_devices_back() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    let manager = gated_manager(&dir, &bus);

    manager.close_usb_gate().unwrap();
    manager.open_usb_gate().await.unwrap();

    assert_eq!(
        fs::read_to_string(bus.join("drivers_autoprobe")).unwrap(),
        "1"
    );
    assert_eq!(
        fs::read_to_string(bus.join("drivers_probe")).unwrap(),
        "1-2.3:1.0"
    );
}

/// A guest that has not claimed every interface leaves them reading as
/// driverless: probing a host driver onto one would put host and guest on the
/// same device at once, which is the corruption the gate exists to prevent.
#[tokio::test]
async fn reopening_the_gate_leaves_a_vm_held_device_alone() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    // Configured, as a device a VM holds always is: the generic driver is bound.
    bind(&bus, "1-2.3", "usb");
    let manager = scripted_gated_manager(&dir, &bus, crosvm_attach_outputs());
    let selector = Selector {
        vid: Some("046d".into()),
        pid: Some("c52b".into()),
        ..Default::default()
    };
    manager.attach_usb(&selector, Some("gui-vm")).await.unwrap();

    manager.close_usb_gate().unwrap();
    manager.open_usb_gate().await.unwrap();

    assert_eq!(
        fs::read_to_string(bus.join("drivers_autoprobe")).unwrap(),
        "1"
    );
    assert!(!bus.join("drivers_probe").exists());
}

/// A device handed back to the host on purpose stops counting as routed:
/// staying unbound would leave it dead on the host and unattached to any VM.
#[tokio::test]
async fn a_device_marked_disconnected_keeps_its_host_driver() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    write(
        dir.path().join("state.json"),
        r#"{"selected_vms":{},"disconnected_devices":["usb-046d:c52b:None"],"crosvm_usb_ports":{}}"#,
    );
    bind(&bus, "1-2.3:1.0", "uas");
    let manager = gated_manager(&dir, &bus);

    manager.reconcile().await.unwrap();

    assert!(!bus.join("drivers/uas/unbind").exists());
}

/// With no descriptor blob in this fixture, `driverPath` falls back to the
/// bound driver. The gate takes it off, so the verdict must be remembered to
/// avoid rebinding and unbinding it on every pass.
#[tokio::test]
async fn a_driver_path_rule_does_not_rebind_what_it_just_released() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let other = usb.join("1-4");
    write(other.join("idVendor"), "1234\n");
    write(other.join("idProduct"), "5678\n");
    write(other.join("busnum"), "1\n");
    write(other.join("devnum"), "5\n");
    // No valid interface class is what makes a driverPath rule apply at all.
    write(usb.join("1-4:1.0/bInterfaceClass"), "ff\n");
    bind(&bus, "1-4:1.0", "uas");
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_passthrough = vec![json!({
        "targetVm": "gui-vm",
        "allow": [{"driverPath": ".*/drivers/uas"}]
    })];
    let manager = DeviceManager::with_roots(
        config,
        NoCommands,
        usb.clone(),
        dir.path().join("sys/pci/devices"),
    )
    .unwrap();

    manager.reconcile().await.unwrap();
    assert_eq!(
        fs::read_to_string(bus.join("drivers/uas/unbind")).unwrap(),
        "1-4:1.0"
    );
    // The unbind the kernel would have done, so the next pass sees no driver.
    fs::remove_file(usb.join("1-4:1.0/driver")).unwrap();

    manager.reconcile().await.unwrap();

    // 1-2.3 is the only unrouted device left, so it holds the last probe:
    // 1-4:1.0 was not handed back to the host.
    assert_eq!(
        fs::read_to_string(bus.join("drivers_probe")).unwrap(),
        "1-2.3:1.0"
    );
}

/// A rule matching a hub is a misconfiguration to report once, not an error
/// to raise on every pass: raising it pins the reconcile loop at its retry
/// interval for as long as the rule stands.
#[tokio::test]
async fn a_rule_matching_a_hub_is_skipped_rather_than_failed() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    bind(&bus, "1-2.3:1.0", "hub");
    let manager = gated_manager(&dir, &bus);
    let selector = Selector {
        vid: Some("046d".into()),
        pid: Some("c52b".into()),
        ..Default::default()
    };

    // NoCommands would fail the attach, so reaching crosvm at all is a failure.
    manager.attach_usb(&selector, Some("gui-vm")).await.unwrap();
    manager.reconcile().await.unwrap();

    assert!(!bus.join("drivers/hub/unbind").exists());
}

#[tokio::test]
async fn a_deployment_that_routes_no_usb_keeps_stock_kernel_binding() {
    for disabled_rule in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let bus = gated_bus(&dir);
        let mut config = config(
            &dir.path().join("state.json"),
            &dir.path().join("vm.sock"),
            None,
        );
        config.usb_passthrough.clear();
        if disabled_rule {
            config.usb_passthrough.push(json!({
                "disable": true,
                "targetVm": "gui-vm",
                "allow": [{"vendorId": "046d", "productId": "c52b"}]
            }));
        }
        let manager = DeviceManager::with_roots(
            config,
            NoCommands,
            bus.join("devices"),
            dir.path().join("sys/pci/devices"),
        )
        .unwrap();

        assert!(!manager.close_usb_gate().unwrap());
        manager.reconcile().await.unwrap();
        // The shutdown path runs even where nothing was gated: it must not
        // write the attribute a host set for itself, nor probe anything.
        write(bus.join("drivers_autoprobe"), "0");
        manager.open_usb_gate().await.unwrap();

        assert_eq!(
            fs::read_to_string(bus.join("drivers_autoprobe")).unwrap(),
            "0"
        );
        assert!(!bus.join("drivers_probe").exists());
    }
}

#[tokio::test]
async fn a_vm_holding_a_device_is_not_read_as_a_host_driver() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    bind(&bus, "1-2.3:1.0", "usbfs");
    let manager = gated_manager(&dir, &bus);

    manager.reconcile().await.unwrap();

    assert!(!bus.join("drivers/usbfs/unbind").exists());
}

/// Records whether the device had been probed when Crosvm was asked to
/// attach it: the probe is what configures an unconfigured device.
#[derive(Debug)]
struct ProbeBeforeAttach {
    probe: std::path::PathBuf,
    outputs: Mutex<VecDeque<Output>>,
    probed_at_attach: Arc<Mutex<Option<String>>>,
}

#[async_trait]
impl CommandRunner for ProbeBeforeAttach {
    async fn run<I, A>(&self, _: &Path, args: I, _: Duration) -> Result<Output>
    where
        I: IntoIterator<Item = A> + Send,
        A: AsRef<OsStr> + Send,
    {
        let args = args
            .into_iter()
            .map(|arg| arg.as_ref().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        if args.windows(2).any(|pair| pair == ["usb", "attach"]) {
            *self.probed_at_attach.lock().unwrap() = fs::read_to_string(&self.probe).ok();
        }
        self.outputs
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("unexpected command: {args:?}"))
    }
}

/// A device that enumerates after a reconcile pass has probed the bus is
/// attached from that pass's later scan, unconfigured. Crosvm's claim of an
/// unconfigured device fails, and the guest then sees every interface as
/// vendor-specific, so the attach path must configure it itself.
#[tokio::test]
async fn attaching_an_unconfigured_routed_device_probes_it_first() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    // Unconfigured: the device exists, its interfaces do not.
    fs::remove_dir_all(usb.join("1-2.3:1.0")).unwrap();
    let probed_at_attach = Arc::new(Mutex::new(None));
    let manager = DeviceManager::with_roots(
        config(
            &dir.path().join("state.json"),
            &dir.path().join("vm.sock"),
            None,
        ),
        ProbeBeforeAttach {
            probe: bus.join("drivers_probe"),
            outputs: Mutex::new(crosvm_attach_outputs()),
            probed_at_attach: Arc::clone(&probed_at_attach),
        },
        usb,
        dir.path().join("sys/pci/devices"),
    )
    .unwrap();
    manager.close_usb_gate().unwrap();

    manager
        .attach_usb(
            &Selector {
                device_node: Some("/dev/bus/usb/001/004".into()),
                ..Selector::default()
            },
            Some("gui-vm"),
        )
        .await
        .unwrap();

    assert_eq!(
        probed_at_attach.lock().unwrap().as_deref(),
        Some("1-2.3"),
        "the device must be configured before Crosvm claims it"
    );
}

#[test]
fn enabling_usb_authorization_closes_defaults_and_authorizes_hubs() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    write(usb.join("usb2/idVendor"), "1d6b\n");
    write(usb.join("usb2/idProduct"), "0003\n");
    write(usb.join("usb2/busnum"), "2\n");
    write(usb.join("usb2/devnum"), "1\n");
    write(usb.join("usb2/bDeviceClass"), "09\n");
    write(usb.join("usb2/authorized"), "0\n");
    write(usb.join("usb2/authorized_default"), "1\n");
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    let manager = DeviceManager::with_roots(
        config,
        NoCommands,
        usb.clone(),
        dir.path().join("sys/pci/devices"),
    )
    .unwrap();

    assert!(manager.enable_usb_authorization().unwrap());

    assert_eq!(
        fs::read_to_string(usb.join("usb2/authorized_default")).unwrap(),
        "0"
    );
    assert_eq!(
        fs::read_to_string(usb.join("usb2/authorized")).unwrap(),
        "1"
    );
}

#[tokio::test]
async fn unauthorized_usb_matches_cached_interface_and_removable() {
    let dir = tempfile::tempdir().unwrap();
    let usb = dir.path().join("sys/usb/devices");
    let device = usb.join("1-2");
    write(device.join("idVendor"), "1234\n");
    write(device.join("idProduct"), "5678\n");
    write(device.join("busnum"), "1\n");
    write(device.join("devnum"), "2\n");
    write(device.join("bcdDevice"), "0123\n");
    write(device.join("bDeviceClass"), "00\n");
    write(device.join("bDeviceSubClass"), "00\n");
    write(device.join("bDeviceProtocol"), "00\n");
    write(device.join("removable"), "fixed\n");
    write(device.join("authorized"), "0\n");
    fs::write(
        device.join("descriptors"),
        [
            18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 0x78, 0x56, 0x23, 0x01, 0, 0, 0, 1, 9, 2, 18, 0,
            1, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 14, 1, 0, 0,
        ],
    )
    .unwrap();

    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_passthrough = vec![json!({
        "targetVm": "gui-vm",
        "allow": [{"interfaceClass": 14, "removable": ["fixed"]}]
    })];
    config.usb_authorization.enable = Some(true);
    let manager =
        DeviceManager::with_roots(config, NoCommands, usb, dir.path().join("sys/pci/devices"))
            .unwrap();

    let devices = manager.usb_list(None, None).await.unwrap();

    assert_eq!(devices.len(), 1);
    assert_eq!(
        devices[0].device.interfaces_text.as_deref(),
        Some(":0e0100:")
    );
    assert_eq!(devices[0].device.removable.as_deref(), Some("fixed"));
}

#[tokio::test]
async fn usb_is_authorized_before_crosvm_attach() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path().join("vm.sock"), "vm generation");
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "0\n");
    let authorized_at_attach = Arc::new(Mutex::new(None));
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    let manager = DeviceManager::with_roots(
        config,
        ProbeBeforeAttach {
            probe: authorized.clone(),
            outputs: Mutex::new(crosvm_attach_outputs()),
            probed_at_attach: Arc::clone(&authorized_at_attach),
        },
        usb,
        dir.path().join("sys/pci/devices"),
    )
    .unwrap();

    manager
        .attach_usb(
            &Selector {
                device_node: Some("/dev/bus/usb/001/004".into()),
                ..Selector::default()
            },
            Some("gui-vm"),
        )
        .await
        .unwrap();

    assert_eq!(authorized_at_attach.lock().unwrap().as_deref(), Some("1"));
    assert_eq!(fs::read_to_string(authorized).unwrap(), "1");
}

#[tokio::test]
async fn detached_usb_is_deauthorized() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path().join("vm.sock"), "vm generation");
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "0\n");
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    let manager = DeviceManager::with_roots(
        config,
        ScriptedCommands {
            outputs: Mutex::new(crosvm_attach_outputs()),
        },
        usb,
        dir.path().join("sys/pci/devices"),
    )
    .unwrap();
    let selector = Selector {
        device_node: Some("/dev/bus/usb/001/004".into()),
        ..Selector::default()
    };
    manager.attach_usb(&selector, Some("gui-vm")).await.unwrap();
    fs::remove_file(dir.path().join("vm.sock")).unwrap();

    let response = api::handle(
        &manager,
        Action::UsbDetach {
            selector: UsbSelector::DeviceNode {
                device_node: "/dev/bus/usb/001/004".into(),
            },
        },
    )
    .await;

    assert!(matches!(response, Response::Ok { .. }));
    assert_eq!(fs::read_to_string(authorized).unwrap(), "0");
}

#[tokio::test]
async fn failed_crosvm_attach_rolls_back_usb_authorization() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path().join("vm.sock"), "vm generation");
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "0\n");
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    let manager = DeviceManager::with_roots(
        config,
        ScriptedCommands {
            outputs: Mutex::new(VecDeque::from([Output {
                status: 0,
                stdout: "devices".into(),
                stderr: String::new(),
            }])),
        },
        usb,
        dir.path().join("sys/pci/devices"),
    )
    .unwrap();

    assert!(
        manager
            .attach_usb(
                &Selector {
                    device_node: Some("/dev/bus/usb/001/004".into()),
                    ..Selector::default()
                },
                Some("gui-vm"),
            )
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(authorized).unwrap(), "0");
}

#[tokio::test]
async fn absent_vm_does_not_cycle_usb_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "0\n");
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    let manager =
        DeviceManager::with_roots(config, NoCommands, usb, dir.path().join("sys/pci/devices"))
            .unwrap();

    let selector = Selector {
        device_node: Some("/dev/bus/usb/001/004".into()),
        ..Selector::default()
    };
    assert!(manager.attach_usb(&selector, Some("gui-vm")).await.is_err());
    assert_eq!(fs::read_to_string(&authorized).unwrap(), "0\n");
    manager.reconcile().await.unwrap();
    assert!(manager.deferred());
    assert_eq!(fs::read_to_string(authorized).unwrap(), "0\n");
}

#[tokio::test]
async fn unresponsive_vm_does_not_authorize_usb() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path().join("vm.sock"), "stale socket");
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "0\n");
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    let manager =
        DeviceManager::with_roots(config, NoCommands, usb, dir.path().join("sys/pci/devices"))
            .unwrap();

    assert!(
        manager
            .attach_usb(
                &Selector {
                    device_node: Some("/dev/bus/usb/001/004".into()),
                    ..Selector::default()
                },
                Some("gui-vm"),
            )
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(authorized).unwrap(), "0\n");
}

#[tokio::test]
async fn detach_deauthorizes_usb_even_when_state_save_fails() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path().join("vm.sock"), "vm generation");
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "0\n");
    let state_dir = dir.path().join("state");
    let state_path = state_dir.join("state.json");
    let mut config = config(&state_path, &dir.path().join("vm.sock"), None);
    config.usb_authorization.enable = Some(true);
    let mut outputs = crosvm_attach_outputs();
    outputs.extend([
        Output {
            status: 0,
            stdout: "devices 3 046d c52b".into(),
            stderr: String::new(),
        },
        Output {
            status: 0,
            stdout: "ok".into(),
            stderr: String::new(),
        },
    ]);
    let manager = DeviceManager::with_roots(
        config,
        ScriptedCommands {
            outputs: Mutex::new(outputs),
        },
        usb,
        dir.path().join("sys/pci/devices"),
    )
    .unwrap();
    let selector = Selector {
        device_node: Some("/dev/bus/usb/001/004".into()),
        ..Selector::default()
    };
    manager.attach_usb(&selector, Some("gui-vm")).await.unwrap();
    assert_eq!(fs::read_to_string(&authorized).unwrap(), "1");

    fs::rename(&state_dir, dir.path().join("old-state")).unwrap();
    write(&state_dir, "blocks state writes\n");
    let response = api::handle(
        &manager,
        Action::UsbDetach {
            selector: UsbSelector::DeviceNode {
                device_node: "/dev/bus/usb/001/004".into(),
            },
        },
    )
    .await;
    assert!(matches!(response, Response::Failed { .. }));
    assert_eq!(fs::read_to_string(authorized).unwrap(), "0");
}

#[tokio::test]
async fn failed_attach_preserves_existing_usb_authorization() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path().join("vm.sock"), "vm generation");
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "1\n");
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    let manager =
        DeviceManager::with_roots(config, NoCommands, usb, dir.path().join("sys/pci/devices"))
            .unwrap();

    assert!(
        manager
            .attach_usb(
                &Selector {
                    device_node: Some("/dev/bus/usb/001/004".into()),
                    ..Selector::default()
                },
                Some("gui-vm"),
            )
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(authorized).unwrap(), "1\n");
}

#[tokio::test]
async fn state_save_failure_does_not_deauthorize_a_vm_held_usb_device() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path().join("vm.sock"), "vm generation");
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "0\n");
    let blocked_parent = dir.path().join("not-a-directory");
    write(&blocked_parent, "file\n");
    let mut config = config(
        &blocked_parent.join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    let manager = DeviceManager::with_roots(
        config,
        ScriptedCommands {
            outputs: Mutex::new(crosvm_attach_outputs()),
        },
        usb,
        dir.path().join("sys/pci/devices"),
    )
    .unwrap();

    assert!(
        manager
            .attach_usb(
                &Selector {
                    device_node: Some("/dev/bus/usb/001/004".into()),
                    ..Selector::default()
                },
                Some("gui-vm"),
            )
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(authorized).unwrap(), "1");
}

#[tokio::test]
async fn deauthorize_unmatched_blocks_an_existing_device() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "1\n");
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    config.usb_authorization.deauthorize_unmatched = true;
    let manager =
        DeviceManager::with_roots(config, NoCommands, usb, dir.path().join("sys/pci/devices"))
            .unwrap();

    manager.reconcile().await.unwrap();

    assert_eq!(fs::read_to_string(authorized).unwrap(), "0");
}

#[tokio::test]
async fn host_allow_keeps_an_existing_device_authorized() {
    let dir = tempfile::tempdir().unwrap();
    let bus = gated_bus(&dir);
    let usb = bus.join("devices");
    let authorized = usb.join("1-2.3/authorized");
    write(&authorized, "0\n");
    let mut config = config(
        &dir.path().join("state.json"),
        &dir.path().join("vm.sock"),
        None,
    );
    config.usb_authorization.enable = Some(true);
    config.usb_authorization.deauthorize_unmatched = true;
    config.usb_authorization.host_allow = vec![json!({"vendorId": "046d", "productId": "c52b"})];
    config.usb_passthrough.clear();
    let manager =
        DeviceManager::with_roots(config, NoCommands, usb, dir.path().join("sys/pci/devices"))
            .unwrap();

    manager.reconcile().await.unwrap();

    assert_eq!(fs::read_to_string(authorized).unwrap(), "1");
}
