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

fn inventory_summary() -> Result<Value, &'static str> {
    let os = read_text("/etc/os-release", 16384).map_err(|_| "cannot read os-release")?;
    let os_id = os_field(&os, "ID").ok_or("os-release lacks a valid ID")?;
    let memory = read_text("/proc/meminfo", 32768).map_err(|_| "cannot read memory information")?;
    let memory_bytes = memory
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|line| {
            let mut fields = line.split_whitespace();
            let kb = fields.next()?.parse::<u64>().ok()?;
            (fields.next()? == "kB").then_some(kb)
        })
        .and_then(|kb| kb.checked_mul(1024))
        .ok_or("cannot parse total memory")?;
    let cpu =
        read_text("/proc/cpuinfo", 4 * 1024 * 1024).map_err(|_| "cannot read CPU information")?;
    let cpu_model = cpu
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| matches!(name.trim(), "model name" | "Hardware"))
        .map(|(_, value)| value.trim())
        .filter(|value| {
            !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
        });
    let cpu_count = cpu
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim() == "processor")
        .count();
    let cpu_count = if cpu_count == 0 {
        std::thread::available_parallelism().map_or(1, usize::from)
    } else {
        cpu_count
    };
    let disk = system_command("/usr/bin/df", &["-B1", "--output=size,avail", "--", "/"])
        .map_err(|_| "cannot query root filesystem")?;
    if !disk.status.success() || !disk.stderr.is_empty() {
        return Err("cannot query root filesystem");
    }
    let mut fields = std::str::from_utf8(&disk.stdout)
        .ok()
        .and_then(|text| text.lines().nth(1))
        .ok_or("cannot parse root filesystem size")?
        .split_whitespace();
    let size = |field: Option<&str>| {
        field
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or("cannot parse root filesystem size")
    };
    let summary = json!({
        "distribution": os_id,
        "version": os_field(&os, "VERSION_ID"),
        "architecture": std::env::consts::ARCH,
        "module_install_protocol": if cfg!(all(target_os="linux",target_arch="x86_64")) { 1 } else { 0 },
        "module_install_platforms": crate::module_runtime::available(),
        "module_lifecycle_protocol":1,
        "module_read_report_protocol":1,
        "script_run_protocol": 1,
        "script_engines": crate::module_runtime::script_engines(),
        "cpu_model": cpu_model,
        "logical_cpus": cpu_count,
        "ram_bytes": memory_bytes,
        "root_total_bytes": size(fields.next())?,
        "root_available_bytes": size(fields.next())?,
    });
    Ok(summary)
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
    let summary = inventory_summary()?;
    let number = |name: &str| {
        summary
            .get(name)
            .and_then(Value::as_u64)
            .ok_or("missing inventory value")
    };
    Ok(stratum_module_sdk::read_report::Inventory {
        architecture: summary
            .get("architecture")
            .and_then(Value::as_str)
            .ok_or("missing architecture")?
            .to_owned(),
        logical_cpus: u32::try_from(number("logical_cpus")?).map_err(|_| "invalid CPU count")?,
        ram_bytes: number("ram_bytes")?,
        root_total_bytes: number("root_total_bytes")?,
        root_available_bytes: number("root_available_bytes")?,
    })
}

fn extend_hardware(mut summary: Value, sys: &std::path::Path) -> Result<String, &'static str> {
    let original = encode(summary.clone())?;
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
