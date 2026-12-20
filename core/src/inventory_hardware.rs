use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

// Limit sysfs reads even on unusually large hosts. Only these fields are read.
const SCAN_LIMIT: usize = 256;
const ITEM_LIMIT: usize = 8;

pub(super) struct Block {
    pub name: String,
    pub size_bytes: u64,
    pub rotational: bool,
    pub removable: bool,
}
pub(super) struct Network {
    pub name: String,
    pub state: String,
}
pub(super) struct Usb {
    pub vendor_id: String,
    pub product_id: String,
    pub product: Option<String>,
}

fn entries(dir: PathBuf) -> impl Iterator<Item = PathBuf> {
    let mut paths: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .take(SCAN_LIMIT)
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort_unstable();
    paths.into_iter()
}

fn field(path: &Path, key: &str, limit: usize) -> Option<String> {
    let mut text = String::new();
    fs::File::open(path.join(key))
        .ok()?
        .take((limit + 2) as u64)
        .read_to_string(&mut text)
        .ok()?;
    let value = text.trim();
    (text.len() <= limit + 1
        && !value.is_empty()
        && value.len() <= limit
        && !value.chars().any(char::is_control))
    .then(|| value.to_owned())
}

fn name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    (name.len() <= 32
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c)))
    .then(|| name.to_owned())
}

fn flag(path: &Path, key: &str) -> Option<bool> {
    match field(path, key, 1)?.as_str() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

pub(super) fn block_devices(sys: &Path) -> Vec<Block> {
    entries(sys.join("block"))
        .filter_map(|path| {
            // /sys/block lists whole devices; require a hardware device link, excluding loop/dm/ram.
            if !path.join("device").is_dir() {
                return None;
            }
            Some(Block {
                name: name(&path)?,
                size_bytes: field(&path, "size", 20)?
                    .parse::<u64>()
                    .ok()?
                    .checked_mul(512)?,
                rotational: flag(&path, "queue/rotational")?,
                removable: flag(&path, "removable")?,
            })
        })
        .take(ITEM_LIMIT)
        .collect()
}

pub(super) fn network_interfaces(sys: &Path) -> Vec<Network> {
    entries(sys.join("class/net"))
        .filter_map(|path| {
            if !path.join("device").is_dir() {
                return None;
            }
            let name = name(&path)?;
            if name == "lo" {
                return None;
            }
            let state = field(&path, "operstate", 16)?;
            if !matches!(
                state.as_str(),
                "unknown" | "notpresent" | "down" | "lowerlayerdown" | "testing" | "dormant" | "up"
            ) {
                return None;
            }
            Some(Network { name, state })
        })
        .take(ITEM_LIMIT)
        .collect()
}

fn usb_id(path: &Path, key: &str) -> Option<String> {
    let id = field(path, key, 4)?;
    (id.len() == 4 && id.bytes().all(|c| c.is_ascii_hexdigit())).then(|| id.to_ascii_lowercase())
}

pub(super) fn usb_devices(sys: &Path) -> Vec<Usb> {
    entries(sys.join("bus/usb/devices"))
        .filter_map(|path| {
            let id = name(&path)?;
            if id.starts_with("usb") {
                return None;
            } // Skip host root hubs.
            Some(Usb {
                vendor_id: usb_id(&path, "idVendor")?,
                product_id: usb_id(&path, "idProduct")?,
                product: field(&path, "product", 48),
            })
        })
        .take(ITEM_LIMIT)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_sysfs_produces_empty_arrays() {
        let absent =
            &std::env::temp_dir().join(format!("stratum-fixture-missing-{}", std::process::id()));
        assert!(!absent.exists());
        assert!(block_devices(absent).is_empty());
        assert!(network_interfaces(absent).is_empty());
        assert!(usb_devices(absent).is_empty());
    }

    #[test]
    fn fixture_reports_only_bounded_public_fields() {
        let sys = std::env::temp_dir().join(format!("stratum-hw-test-{}", std::process::id()));
        fs::create_dir(&sys).unwrap();
        let put = |name: &str, value: &str| {
            let path = sys.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, value).unwrap();
        };
        fs::create_dir_all(sys.join("block/sda/device")).unwrap();
        put("block/sda/size", "4096\n");
        put("block/sda/removable", "0\n");
        put("block/sda/queue/rotational", "1\n");
        put("block/loop0/size", "2048\n");
        fs::create_dir_all(sys.join("class/net/eth0/device")).unwrap();
        put("class/net/eth0/operstate", "up\n");
        put("class/net/eth0/address", "02:00:00:00:00:01\n");
        put("class/net/veth0/operstate", "up\n");
        for n in 10..20 {
            put(&format!("bus/usb/devices/1-{n}/idVendor"), "0ABC\n");
            put(&format!("bus/usb/devices/1-{n}/idProduct"), "00f0\n");
            put(&format!("bus/usb/devices/1-{n}/product"), "Fixture\n");
            put(&format!("bus/usb/devices/1-{n}/serial"), "ignored\n");
        }
        let block = block_devices(&sys);
        assert_eq!(block.len(), 1);
        assert_eq!(block[0].name, "sda");
        assert_eq!(block[0].size_bytes, 2_097_152);
        assert!(block[0].rotational);
        assert!(!block[0].removable);
        let network = network_interfaces(&sys);
        assert_eq!(network.len(), 1);
        assert_eq!(network[0].name, "eth0");
        assert_eq!(network[0].state, "up");
        let usb = usb_devices(&sys);
        assert_eq!(usb.len(), ITEM_LIMIT);
        assert_eq!(usb[0].vendor_id, "0abc");
        assert_eq!(usb[0].product_id, "00f0");
        assert_eq!(usb[0].product.as_deref(), Some("Fixture"));
    }
}
