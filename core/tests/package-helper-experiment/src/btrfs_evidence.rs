//! Experimental kernel identity evidence, not a production provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subvolume {
    pub fsid: [u8; 16],
    pub id: u64,
    pub uuid: [u8; 16],
    pub parent_uuid: [u8; 16],
    pub generation: u64,
    pub change_transaction: u64,
    pub creation_transaction: u64,
    pub received_uuid: [u8; 16],
    pub readonly: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub fsid: [u8; 16],
    pub source_id: u64,
    pub source_uuid: [u8; 16],
    pub snapshot_id: u64,
    pub snapshot_uuid: [u8; 16],
    pub generation: u64,
    pub change_transaction: u64,
    pub creation_transaction: u64,
}

fn valid(v: &Subvolume) -> bool {
    v.fsid != [0; 16]
        && v.uuid != [0; 16]
        && v.id >= 256
        && v.generation > 0
        && v.change_transaction > 0
        && v.creation_transaction > 0
        && v.received_uuid == [0; 16]
}

impl Receipt {
    pub fn issue(source: &Subvolume, snapshot: &Subvolume) -> Result<Self, &'static str> {
        if !valid(source)
            || !valid(snapshot)
            || source.readonly
            || !snapshot.readonly
            || source.fsid != snapshot.fsid
            || source.id == snapshot.id
            || source.uuid == snapshot.uuid
            || snapshot.parent_uuid != source.uuid
            || snapshot.change_transaction != snapshot.creation_transaction
        {
            return Err("invalid_snapshot_lineage");
        }
        Ok(Self {
            fsid: source.fsid,
            source_id: source.id,
            source_uuid: source.uuid,
            snapshot_id: snapshot.id,
            snapshot_uuid: snapshot.uuid,
            generation: snapshot.generation,
            change_transaction: snapshot.change_transaction,
            creation_transaction: snapshot.creation_transaction,
        })
    }
    pub fn verify(&self, source: &Subvolume, snapshot: &Subvolume) -> Result<(), &'static str> {
        if Self::issue(source, snapshot)? != *self {
            return Err("snapshot_identity_changed");
        }
        Ok(())
    }
    pub fn verify_restored(
        &self,
        snapshot: &Subvolume,
        restored: &Subvolume,
    ) -> Result<(), &'static str> {
        if !valid(snapshot)
            || !snapshot.readonly
            || snapshot.fsid != self.fsid
            || snapshot.id != self.snapshot_id
            || snapshot.uuid != self.snapshot_uuid
            || snapshot.parent_uuid != self.source_uuid
            || snapshot.generation < self.generation
            || snapshot.change_transaction != self.change_transaction
            || snapshot.creation_transaction != self.creation_transaction
        {
            return Err("snapshot_identity_changed");
        }
        if !valid(restored)
            || restored.readonly
            || restored.fsid != self.fsid
            || restored.id == self.source_id
            || restored.id == self.snapshot_id
            || restored.uuid == self.source_uuid
            || restored.uuid == self.snapshot_uuid
            || restored.parent_uuid != self.snapshot_uuid
        {
            return Err("invalid_restored_lineage");
        }
        Ok(())
    }
    pub fn encode(&self) -> String {
        format!(
            "btrfs-v2\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            hex(&self.fsid),
            self.source_id,
            hex(&self.source_uuid),
            self.snapshot_id,
            hex(&self.snapshot_uuid),
            self.generation,
            self.change_transaction,
            self.creation_transaction
        )
    }
    pub fn decode(data: &str) -> Result<Self, &'static str> {
        if data.len() > 512 {
            return Err("invalid_receipt");
        }
        let fields: Vec<_> = data
            .strip_suffix('\n')
            .ok_or("invalid_receipt")?
            .split('\t')
            .collect();
        let ["btrfs-v2", fsid, root_id, root_uuid, snap_id, snap_uuid, generation, change, creation] =
            fields.as_slice()
        else {
            return Err("invalid_receipt");
        };
        fn uuid(raw: &str) -> Result<[u8; 16], &'static str> {
            if raw.len() != 32
                || !raw
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            {
                return Err("invalid_receipt_uuid");
            }
            let mut bytes = [0; 16];
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16)
                    .map_err(|_| "invalid_receipt_uuid")?;
            }
            if bytes == [0; 16] {
                return Err("invalid_receipt_uuid");
            }
            Ok(bytes)
        }
        let receipt = Self {
            fsid: uuid(fsid)?,
            source_id: root_id.parse().map_err(|_| "invalid_receipt")?,
            source_uuid: uuid(root_uuid)?,
            snapshot_id: snap_id.parse().map_err(|_| "invalid_receipt")?,
            snapshot_uuid: uuid(snap_uuid)?,
            generation: generation.parse().map_err(|_| "invalid_receipt")?,
            change_transaction: change.parse().map_err(|_| "invalid_receipt")?,
            creation_transaction: creation.parse().map_err(|_| "invalid_receipt")?,
        };
        if receipt.source_id < 256
            || receipt.snapshot_id < 256
            || receipt.source_id == receipt.snapshot_id
            || receipt.source_uuid == receipt.snapshot_uuid
            || receipt.generation == 0
            || receipt.change_transaction == 0
            || receipt.creation_transaction != receipt.change_transaction
            || receipt.encode() != data
        {
            return Err("invalid_receipt");
        }
        Ok(receipt)
    }
    pub fn authorize_bound(
        &self,
        expected_id: &str,
        actual_digest: &str,
        expected_digest: &str,
        source: &Subvolume,
        snapshot: &Subvolume,
    ) -> Result<(), &'static str> {
        if expected_id != self.receipt_id()
            || actual_digest != expected_digest
            || actual_digest.len() != 64
            || !actual_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err("snapshot_binding_mismatch");
        }
        self.verify(source, snapshot)
    }
    pub fn receipt_id(&self) -> String {
        hex(&self.snapshot_uuid)
    }
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(target_arch = "x86_64")]
pub fn inspect_dir(path: &std::path::Path) -> Result<Subvolume, &'static str> {
    use std::{
        fs::OpenOptions,
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    };
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "unsafe_subvolume")?;
    let fd = dir.as_raw_fd();
    // Linux x86_64 UAPI (_IOR), linux/btrfs.h; request sizes and field offsets
    // match btrfs_ioctl_fs_info_args and btrfs_ioctl_get_subvol_info_args.
    fn read_ioctl<const N: usize>(fd: i32, nr: u64) -> Result<[u8; N], &'static str> {
        let mut data = [0u8; N];
        let request = (2u64 << 30) | ((N as u64) << 16) | (0x94 << 8) | nr;
        // Kernel writes exactly the request's encoded size into this valid buffer.
        if unsafe { libc::ioctl(fd, request as libc::c_ulong, data.as_mut_ptr()) } < 0 {
            eprintln!(
                "Btrfs read-only ioctl {nr} denied: {}",
                std::io::Error::last_os_error()
            );
            return Err("btrfs_ioctl_failed");
        }
        Ok(data)
    }
    let fs = read_ioctl::<1024>(fd, 31)?;
    let info = read_ioctl::<504>(fd, 60)?;
    let flags = read_ioctl::<8>(fd, 25)?;
    fn read_u64(data: &[u8], offset: usize) -> u64 {
        u64::from_ne_bytes(data[offset..offset + 8].try_into().unwrap())
    }
    if read_u64(&fs, 8) != 1 {
        return Err("multi_device_not_supported_in_fixture");
    }
    let volume = Subvolume {
        fsid: fs[16..32].try_into().unwrap(),
        id: read_u64(&info, 0),
        uuid: info[296..312].try_into().unwrap(),
        parent_uuid: info[312..328].try_into().unwrap(),
        generation: read_u64(&info, 280),
        change_transaction: read_u64(&info, 344),
        creation_transaction: read_u64(&info, 352),
        received_uuid: info[328..344].try_into().unwrap(),
        readonly: read_u64(&flags, 0) & 2 != 0,
    };
    if !valid(&volume) {
        return Err("invalid_btrfs_identity");
    }
    Ok(volume)
}

#[cfg(not(target_arch = "x86_64"))]
pub fn inspect_dir(_path: &std::path::Path) -> Result<Subvolume, &'static str> {
    Err("unsupported_btrfs_fixture_architecture")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn volume(id: u64, uuid: u8, parent: u8, readonly: bool) -> Subvolume {
        Subvolume {
            fsid: [9; 16],
            id,
            uuid: [uuid; 16],
            parent_uuid: [parent; 16],
            generation: 100,
            change_transaction: 100,
            creation_transaction: 100,
            received_uuid: [0; 16],
            readonly,
        }
    }
    #[test]
    fn receipt_requires_exact_readonly_child_and_distinct_writable_restore() {
        let root = volume(256, 1, 0, false);
        let snapshot = volume(257, 2, 1, true);
        let restored = volume(258, 3, 2, false);
        let receipt = Receipt::issue(&root, &snapshot).unwrap();
        assert!(receipt.verify(&root, &snapshot).is_ok());
        assert!(receipt.verify_restored(&snapshot, &restored).is_ok());
        // Creating a child can advance root-item generation, not inode ctransid.
        let later_snapshot = Subvolume {
            generation: 101,
            ..snapshot.clone()
        };
        assert!(receipt.verify(&root, &later_snapshot).is_err());
        assert!(receipt.verify_restored(&later_snapshot, &restored).is_ok());
        assert!(receipt
            .verify_restored(
                &Subvolume {
                    change_transaction: 101,
                    ..later_snapshot.clone()
                },
                &restored
            )
            .is_err());
        assert!(receipt
            .verify_restored(
                &Subvolume {
                    creation_transaction: 101,
                    ..later_snapshot
                },
                &restored
            )
            .is_err());

        let digest = "a".repeat(64);
        assert!(receipt
            .authorize_bound(&receipt.receipt_id(), &digest, &digest, &root, &snapshot)
            .is_ok());
        assert!(receipt
            .authorize_bound(&"f".repeat(32), &digest, &digest, &root, &snapshot)
            .is_err());
        assert!(receipt
            .authorize_bound(
                &receipt.receipt_id(),
                &"b".repeat(64),
                &digest,
                &root,
                &snapshot
            )
            .is_err());
        let mut drift = snapshot.clone();
        drift.generation += 1;
        assert!(receipt
            .authorize_bound(&receipt.receipt_id(), &digest, &digest, &root, &drift)
            .is_err());

        let encoded = receipt.encode();
        assert_eq!(Receipt::decode(&encoded).unwrap(), receipt);
        assert!(Receipt::decode(&(encoded.clone() + "extra")).is_err());
        assert!(Receipt::decode(&encoded.replace("btrfs-v2", "btrfs-v3")).is_err());
        assert!(Receipt::decode(&encoded.replace("257", "0257")).is_err());
        assert!(
            Receipt::decode(&encoded.replace(&receipt.receipt_id(), &"00".repeat(16))).is_err()
        );

        let mut changed = root.clone();
        changed.generation += 5;
        assert!(receipt.verify(&changed, &snapshot).is_ok());
        for suspect in [
            Subvolume {
                fsid: [8; 16],
                ..snapshot.clone()
            },
            Subvolume {
                parent_uuid: [4; 16],
                ..snapshot.clone()
            },
            Subvolume {
                readonly: false,
                ..snapshot.clone()
            },
            Subvolume {
                uuid: [0; 16],
                ..snapshot.clone()
            },
            Subvolume {
                generation: 101,
                ..snapshot.clone()
            },
        ] {
            assert!(receipt.verify(&root, &suspect).is_err());
        }
        assert!(Receipt::issue(&root, &root).is_err());
        assert!(receipt.verify_restored(&snapshot, &root).is_err());
        assert!(receipt
            .verify_restored(
                &snapshot,
                &Subvolume {
                    readonly: true,
                    ..restored
                }
            )
            .is_err());
    }
}
