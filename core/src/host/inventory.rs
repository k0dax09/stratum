use crate::host::{os_field, read_text, system_command};
use serde_json::{json, Value};

#[path = "inventory_hardware.rs"]
mod hardware;

const DETAIL_LIMIT: usize = 1024;

fn encode(value: Value) -> Result<String, &'static str> {
    let detail = value.to_string();
    if detail.len() > DETAIL_LIMIT {
        return Err("inventory report exceeds size limit");
    }
    Ok(detail)
}

/// Shared hardware facts; unlike full inventory, these do not depend on OS
/// release metadata, optional interpreter profiles or their trust scans.
struct CapacityFacts {
    cpu_model: Option<String>,
    logical_cpus: usize,
    ram_bytes: u64,
    root_total_bytes: u64,
    root_available_bytes: u64,
}

impl CapacityFacts {
    fn report(&self) -> Result<stratum_module_sdk::read_report::Inventory, &'static str> {
        Ok(stratum_module_sdk::read_report::Inventory {
            architecture: std::env::consts::ARCH.into(),
            logical_cpus: u32::try_from(self.logical_cpus).map_err(|_| "invalid CPU count")?,
            ram_bytes: self.ram_bytes,
            root_total_bytes: self.root_total_bytes,
            root_available_bytes: self.root_available_bytes,
        })
    }
}

fn capacity_facts(
    memory: &str,
    cpu: &str,
    disk: &[u8],
    fallback_cpu_count: impl FnOnce() -> usize,
) -> Result<CapacityFacts, &'static str> {
    let ram_bytes = memory
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|line| {
            let mut fields = line.split_whitespace();
            let kb = fields.next()?.parse::<u64>().ok()?;
            (fields.next()? == "kB").then_some(kb)
        })
        .and_then(|kb| kb.checked_mul(1024))
        .ok_or("cannot parse total memory")?;
    let mut cpu_model = None;
    let mut logical_cpus = 0;
    for (name, value) in cpu.lines().filter_map(|line| line.split_once(':')) {
        match name.trim() {
            "model name" | "Hardware" if cpu_model.is_none() => cpu_model = Some(value.trim()),
            "processor" => logical_cpus += 1,
            _ => {}
        }
    }
    let cpu_model = cpu_model
        .filter(|value| {
            !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
        })
        .map(str::to_owned);
    if logical_cpus == 0 {
        logical_cpus = fallback_cpu_count();
    }
    let mut fields = std::str::from_utf8(disk)
        .ok()
        .and_then(|text| text.lines().nth(1))
        .ok_or("cannot parse root filesystem size")?
        .split_whitespace();
    let size = |field: Option<&str>| {
        field
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or("cannot parse root filesystem size")
    };
    Ok(CapacityFacts {
        cpu_model,
        logical_cpus,
        ram_bytes,
        root_total_bytes: size(fields.next())?,
        root_available_bytes: size(fields.next())?,
    })
}

fn collect_capacity() -> Result<CapacityFacts, &'static str> {
    let memory = read_text("/proc/meminfo", 32768).map_err(|_| "cannot read memory information")?;
    let cpu =
        read_text("/proc/cpuinfo", 4 * 1024 * 1024).map_err(|_| "cannot read CPU information")?;
    let disk = system_command("/usr/bin/df", &["-B1", "--output=size,avail", "--", "/"])
        .map_err(|_| "cannot query root filesystem")?;
    if !disk.status.success() || !disk.stderr.is_empty() {
        return Err("cannot query root filesystem");
    }
    capacity_facts(&memory, &cpu, &disk.stdout, || {
        std::thread::available_parallelism().map_or(1, usize::from)
    })
}

fn inventory_summary_from(
    os: &str,
    facts: CapacityFacts,
    module_platforms: Vec<&'static str>,
    script_engines: Vec<&'static str>,
    service_report: bool,
) -> Result<Value, &'static str> {
    let os_id = os_field(os, "ID").ok_or("os-release lacks a valid ID")?;
    Ok(json!({
        "distribution": os_id,
        "version": os_field(os, "VERSION_ID"),
        "architecture": std::env::consts::ARCH,
        "module_install_protocol": if cfg!(all(target_os="linux",target_arch="x86_64")) { 1 } else { 0 },
        "module_install_platforms": module_platforms,
        "module_lifecycle_protocol":1,
        "artifact_retry_protocol":1,
        "module_read_report_protocol":1,
        "module_service_report_protocol":if service_report {1}else{0},
        "script_run_protocol": 1,
        "script_engines": script_engines,
        "cpu_model": facts.cpu_model,
        "logical_cpus": facts.logical_cpus,
        "ram_bytes": facts.ram_bytes,
        "root_total_bytes": facts.root_total_bytes,
        "root_available_bytes": facts.root_available_bytes,
    }))
}

fn inventory_summary() -> Result<Value, &'static str> {
    let os = read_text("/etc/os-release", 16384).map_err(|_| "cannot read os-release")?;
    // Preserve full inventory's early OS validation before collecting hardware.
    os_field(&os, "ID").ok_or("os-release lacks a valid ID")?;
    let facts = collect_capacity()?;
    inventory_summary_from(
        &os,
        facts,
        crate::module_runtime::available(),
        crate::module_runtime::script_engines(),
        crate::host::services::available(),
    )
}
fn observe_policy(
    file: Option<&std::ffi::OsStr>,
    publisher: Option<&std::ffi::OsStr>,
    key: Option<&std::ffi::OsStr>,
) -> Value {
    use crate::publisher_trust::{policy_document::PolicyDocument, TrustStore};
    match (file, publisher, key) {
        (None, None, None) => json!({"status":"not_configured"}),
        (Some(file), None, None) => match PolicyDocument::read(std::path::Path::new(file)) {
            Ok(doc) => {
                json!({"status":"file","policy_sha256":doc.policy_sha256(),"revision":doc.history().len()})
            }
            Err(_) => json!({"status":"unavailable"}),
        },
        (None, Some(publisher), Some(key)) => {
            let valid = publisher
                .to_str()
                .zip(key.to_str())
                .and_then(|(p, k)| crate::module_bundle::decode_hex::<32>(k).map(|k| (p, k)))
                .is_some_and(|(p, k)| TrustStore::single(p.into(), k).is_ok());
            if valid {
                json!({"status":"legacy_single_key"})
            } else {
                json!({"status":"unavailable"})
            }
        }
        // Ambiguous configurations must not be treated as file-policy adoption.
        _ => json!({"status":"unavailable"}),
    }
}

pub fn inventory() -> Result<String, &'static str> {
    let mut summary = inventory_summary()?;
    summary["module_trust"] = observe_policy(
        std::env::var_os("STRATUM_MODULE_TRUST_FILE").as_deref(),
        std::env::var_os("STRATUM_MODULE_PUBLISHER").as_deref(),
        std::env::var_os("STRATUM_MODULE_PUBLISHER_KEY").as_deref(),
    );
    extend_hardware(summary, std::path::Path::new("/sys"))
}
pub(crate) fn report_inventory() -> Result<stratum_module_sdk::read_report::Inventory, &'static str>
{
    // inventory.read does not grant OS observations or require surveying
    // interpreter profiles; only the typed hardware fields leave this boundary.
    collect_capacity()?.report()
}

// Descriptive values are individually bounded, but JSON escaping plus the
// protocol/policy fields can still exceed the wire limit. Keep exact
// compatibility and policy observations; omit only optional descriptions.
fn fit_base_summary(mut summary: Value) -> Result<(Value, String), &'static str> {
    if !summary.is_object() {
        return Err("invalid inventory summary");
    }
    let mut encoded = summary.to_string();
    for key in ["cpu_model", "version"] {
        if encoded.len() <= DETAIL_LIMIT {
            break;
        }
        if let Some(field) = summary.get_mut(key) {
            if !field.is_null() {
                *field = Value::Null;
                encoded = summary.to_string();
            }
        }
    }
    if encoded.len() > DETAIL_LIMIT {
        return Err("inventory report exceeds size limit");
    }
    Ok((summary, encoded))
}

fn extend_hardware(summary: Value, sys: &std::path::Path) -> Result<String, &'static str> {
    let (mut summary, original) = fit_base_summary(summary)?;
    let fields = ["block_devices", "network_interfaces", "usb_devices"];
    for key in fields {
        summary[key] = json!([]);
    }
    if summary.to_string().len() > DETAIL_LIMIT {
        return Ok(original);
    }
    let blocks = hardware::block_devices(sys).into_iter().map(|d| json!({
        "name": d.name, "size_bytes": d.size_bytes, "rotational": d.rotational, "removable": d.removable,
    }));
    let net = hardware::network_interfaces(sys).into_iter().map(|d| {
        json!({
            "name": d.name, "state": d.state,
        })
    });
    let usb = hardware::usb_devices(sys).into_iter().map(|d| {
        json!({
            "vendor_id": d.vendor_id, "product_id": d.product_id, "product": d.product,
        })
    });
    // Give each category a turn. Measure encoded bytes (including JSON escaping)
    // and keep the base summary even if none of the optional records fit.
    let mut buckets: [(Box<dyn Iterator<Item = Value>>, &str); 3] = [
        (Box::new(blocks), fields[0]),
        (Box::new(net), fields[1]),
        (Box::new(usb), fields[2]),
    ];
    loop {
        let mut progress = false;
        for (items, key) in &mut buckets {
            if let Some(item) = items.next() {
                progress = true;
                summary[*key].as_array_mut().unwrap().push(item);
                if summary.to_string().len() > DETAIL_LIMIT {
                    summary[*key].as_array_mut().unwrap().pop();
                }
            }
        }
        if !progress {
            return encode(summary);
        }
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn inventory_policy_observation_distinguishes_missing_legacy_and_unavailable() {
        assert_eq!(
            observe_policy(None, None, None),
            json!({"status":"not_configured"})
        );
        let key = "ab".repeat(32);
        assert_eq!(
            observe_policy(None, Some(OsStr::new("lab")), Some(OsStr::new(&key))),
            json!({"status":"legacy_single_key"})
        );
        assert_eq!(
            observe_policy(None, Some(OsStr::new("lab")), None),
            json!({"status":"unavailable"})
        );
        assert_eq!(
            observe_policy(Some(OsStr::new("relative-policy")), None, None),
            json!({"status":"unavailable"})
        );
        assert_eq!(
            observe_policy(
                Some(OsStr::new("/nonexistent-policy")),
                Some(OsStr::new("lab")),
                Some(OsStr::new(&key))
            ),
            json!({"status":"unavailable"})
        );
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    fn pathological(distribution: &str) -> Value {
        json!({
            "distribution": distribution,
            "version": "\"".repeat(128),
            "architecture": "x86_64",
            "module_install_protocol": 1,
            "module_install_platforms": ["linux-x86_64-static", "linux-x86_64-python3"],
            "module_lifecycle_protocol": 1,
            "artifact_retry_protocol": 1,
            "module_read_report_protocol": 1,
            "module_service_report_protocol": 1,
            "script_run_protocol": 1,
            "script_engines": ["bash", "lua54"],
            "cpu_model": "\\".repeat(128),
            "logical_cpus": 4294967295u64,
            "ram_bytes": u64::MAX,
            "root_total_bytes": u64::MAX,
            "root_available_bytes": u64::MAX,
            "module_trust": {"status":"file","policy_sha256":"ab".repeat(32),"revision":128},
        })
    }

    #[test]
    fn oversized_descriptions_never_drop_exact_compatibility_or_policy() {
        let sys = tempfile::tempdir().unwrap();
        for distribution in ["altlinux".to_owned(), "\\".repeat(128)] {
            let original = pathological(&distribution);
            assert!(original.to_string().len() > DETAIL_LIMIT);
            let result = extend_hardware(original.clone(), sys.path()).unwrap();
            assert!(result.len() <= DETAIL_LIMIT);
            let fitted: Value = serde_json::from_str(&result).unwrap();
            assert_eq!(fitted["cpu_model"], Value::Null);
            if distribution == "altlinux" {
                assert_eq!(fitted["version"], original["version"]);
            } else {
                assert_eq!(fitted["version"], Value::Null);
            }
            for (key, value) in original.as_object().unwrap() {
                if key != "cpu_model" && key != "version" {
                    assert_eq!(&fitted[key], value, "{key}");
                }
            }
        }
    }

    #[test]
    fn normal_descriptions_are_unchanged_and_essential_overflow_fails_closed() {
        let sys = tempfile::tempdir().unwrap();
        let mut original = pathological("altlinux");
        original["version"] = json!("11");
        original["cpu_model"] = json!("AMD Ryzen");
        let report: Value =
            serde_json::from_str(&extend_hardware(original.clone(), sys.path()).unwrap()).unwrap();
        for (key, value) in original.as_object().unwrap() {
            assert_eq!(&report[key], value, "{key}");
        }
        original["distribution"] = json!("x".repeat(DETAIL_LIMIT));
        assert!(extend_hardware(original, sys.path()).is_err());
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn capacity_facts_produce_exact_typed_observation_without_os_or_runtime_probes() {
        let facts = capacity_facts(
            "MemTotal:       8192 kB\nMemFree: 1000 kB\n",
            "processor : 0\nmodel name : Fixture CPU\nprocessor : 1\n",
            b"     1B-blocks       Avail\n  10485760  4194304\n",
            || panic!("processor count already available"),
        )
        .unwrap();
        assert_eq!(facts.cpu_model.as_deref(), Some("Fixture CPU"));
        let typed = facts.report().unwrap();
        assert_eq!(typed.architecture, std::env::consts::ARCH);
        assert_eq!(typed.logical_cpus, 2);
        assert_eq!(typed.ram_bytes, 8192 * 1024);
        assert_eq!(typed.root_total_bytes, 10485760);
        assert_eq!(typed.root_available_bytes, 4194304);
        // Same facts supply ordinary full inventory, without changing its shape.
        let summary = inventory_summary_from(
            "ID=altlinux\nVERSION_ID=11\n",
            facts,
            vec!["linux-x86_64-static"],
            vec!["lua54"],
            true,
        )
        .unwrap();
        assert_eq!(summary["distribution"], "altlinux");
        assert_eq!(summary["cpu_model"], "Fixture CPU");
        assert_eq!(summary["logical_cpus"], typed.logical_cpus);
        assert_eq!(summary["ram_bytes"], typed.ram_bytes);
        assert_eq!(summary["root_total_bytes"], typed.root_total_bytes);
        assert_eq!(summary["root_available_bytes"], typed.root_available_bytes);
        assert_eq!(
            summary["module_install_platforms"],
            json!(["linux-x86_64-static"])
        );
        assert_eq!(summary["script_engines"], json!(["lua54"]));
        assert_eq!(summary["module_service_report_protocol"], 1);
    }

    #[test]
    fn capacity_sources_keep_fallback_and_fail_closed_on_invalid_data() {
        let memory = "MemTotal: 1 kB\n";
        let disk = b"size avail\n10 1\n";
        let facts = capacity_facts(memory, "Hardware : ARM\n", disk, || 3).unwrap();
        assert_eq!(facts.report().unwrap().logical_cpus, 3);
        assert_eq!(facts.cpu_model.as_deref(), Some("ARM"));
        for bad in [
            "MemTotal: 2 GB\n",
            "MemTotal: 18446744073709551615 kB\n",
            "MemFree: 1 kB\n",
        ] {
            assert!(capacity_facts(bad, "", disk, || 1).is_err());
        }
        for bad in [
            b"invalid".as_slice(),
            b"size avail\nnot-number 1\n",
            b"size avail\n10\n",
        ] {
            assert!(capacity_facts(memory, "", bad, || 1).is_err());
        }
        let facts = capacity_facts(memory, "", disk, || 1).unwrap();
        assert!(inventory_summary_from("VERSION_ID=11\n", facts, vec![], vec![], false).is_err());
    }
}
