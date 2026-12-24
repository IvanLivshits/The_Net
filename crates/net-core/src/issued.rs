use crate::{
    device_cert::{DeviceActions, DeviceName, DeviceRole},
    id::NodeId,
};

const VERSION: u8 = 0x01;
const FULL: u8 = 0x01;
const LIMITED: u8 = 0x02;
const MAX_NAME: u64 = 64;

pub(crate) const MAX_DEVICES: usize = 4096;
pub(crate) const MAX_BYTES: u64 = 1 + 4 + MAX_DEVICES as u64 * (32 + 1 + 8 + 1 + MAX_NAME);

type Outcome<T> = Result<T, &'static str>;

/// One certificate that the root machine issued.
///
/// The root machine keeps these entries in a file that is local and not signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedDevice {
    node: NodeId,
    role: DeviceRole,
    issued_at: u64,
    name: DeviceName,
}

impl IssuedDevice {
    pub(crate) fn new(node: NodeId, role: DeviceRole, issued_at: u64, name: DeviceName) -> Self {
        Self {
            node,
            role,
            issued_at,
            name,
        }
    }

    /// The key of the device.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The name that the person gave the device.
    pub fn name(&self) -> &DeviceName {
        &self.name
    }

    /// The role of the device.
    pub fn role(&self) -> &DeviceRole {
        &self.role
    }

    /// When the certificate was issued, in seconds since the Unix epoch.
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }
}

pub(crate) fn encode(devices: &[IssuedDevice]) -> Outcome<Vec<u8>> {
    let count = u32::try_from(devices.len()).map_err(|_| TOO_MANY)?;
    let mut bytes = Vec::with_capacity(5 + devices.len() * 64);
    bytes.push(VERSION);
    bytes.extend_from_slice(&count.to_be_bytes());
    for device in devices {
        let name = device.name.as_str().as_bytes();
        bytes.extend_from_slice(device.node.as_bytes());
        bytes.push(match device.role {
            DeviceRole::Full => FULL,
            DeviceRole::Limited(_) => LIMITED,
        });
        bytes.extend_from_slice(&device.issued_at.to_be_bytes());
        bytes.push(device.name.length());
        bytes.extend_from_slice(name);
    }
    Ok(bytes)
}

pub(crate) fn decode(bytes: &[u8]) -> Outcome<Vec<IssuedDevice>> {
    let (version, rest) = bytes.split_first().ok_or(CUT_SHORT)?;
    if *version != VERSION {
        return Err("the version is not known");
    }
    let (count, mut rest) = rest.split_first_chunk::<4>().ok_or(CUT_SHORT)?;
    let count = u32::from_be_bytes(*count) as usize;
    if count > MAX_DEVICES {
        return Err(TOO_MANY);
    }

    let mut devices = Vec::with_capacity(count);
    for _ in 0..count {
        let (device, after) = entry(rest)?;
        devices.push(device);
        rest = after;
    }
    if !rest.is_empty() {
        return Err("bytes follow the last device");
    }
    Ok(devices)
}

const CUT_SHORT: &str = "the bytes end too early";
const TOO_MANY: &str = "the file holds too many devices";

fn entry(bytes: &[u8]) -> Outcome<(IssuedDevice, &[u8])> {
    let (node, rest) = bytes.split_first_chunk::<32>().ok_or(CUT_SHORT)?;
    let (role, rest) = rest.split_first().ok_or(CUT_SHORT)?;
    let (issued_at, rest) = rest.split_first_chunk::<8>().ok_or(CUT_SHORT)?;
    let (length, rest) = rest.split_first().ok_or(CUT_SHORT)?;
    let (name, rest) = rest
        .split_at_checked(usize::from(*length))
        .ok_or(CUT_SHORT)?;

    let node = NodeId::from_bytes(node).ok_or("a key of a device is not valid")?;
    let role = match *role {
        FULL => DeviceRole::Full,
        LIMITED => DeviceRole::Limited(DeviceActions::none()),
        _ => return Err("a role is not known"),
    };
    let name = String::from_utf8(name.to_vec())
        .ok()
        .and_then(|name| DeviceName::try_from(name).ok())
        .ok_or("a name of a device is not valid")?;
    Ok((
        IssuedDevice {
            node,
            role,
            issued_at: u64::from_be_bytes(*issued_at),
            name,
        },
        rest,
    ))
}

#[cfg(test)]
mod tests {
    use super::{IssuedDevice, MAX_BYTES, MAX_DEVICES, decode, encode};
    use crate::{
        device_cert::{DeviceActions, DeviceRole},
        revocation::testing::node,
    };

    fn device(seed: u8, name: &str, role: DeviceRole) -> IssuedDevice {
        IssuedDevice::new(
            node(seed),
            role,
            1_765_000_000 + u64::from(seed),
            name.parse().unwrap(),
        )
    }

    fn two() -> Vec<IssuedDevice> {
        vec![
            device(1, "laptop", DeviceRole::Full),
            device(2, "", DeviceRole::Limited(DeviceActions::none())),
        ]
    }

    #[test]
    fn an_entry_gives_back_its_fields() {
        let device = device(3, "phone", DeviceRole::Full);

        assert_eq!(device.node(), node(3));
        assert_eq!(device.name().as_str(), "phone");
        assert_eq!(*device.role(), DeviceRole::Full);
        assert_eq!(device.issued_at(), 1_765_000_003);
    }

    #[test]
    fn the_layout_is_the_version_the_count_and_the_entries() {
        let bytes = encode(&two()).unwrap();

        let mut expected = vec![0x01, 0, 0, 0, 2];
        expected.extend_from_slice(node(1).as_bytes());
        expected.push(0x01);
        expected.extend_from_slice(&1_765_000_001u64.to_be_bytes());
        expected.push(6);
        expected.extend_from_slice(b"laptop");
        expected.extend_from_slice(node(2).as_bytes());
        expected.push(0x02);
        expected.extend_from_slice(&1_765_000_002u64.to_be_bytes());
        expected.push(0);
        assert_eq!(bytes, expected);
        assert_eq!(encode(&[]).unwrap(), [0x01, 0, 0, 0, 0]);
    }

    #[test]
    fn the_devices_come_back_in_the_order_of_the_file() {
        assert_eq!(decode(&encode(&two()).unwrap()).unwrap(), two());
        assert_eq!(decode(&encode(&[]).unwrap()).unwrap(), []);
    }

    #[test]
    fn a_name_of_64_bytes_fits() {
        let long = vec![device(1, &"n".repeat(64), DeviceRole::Full)];

        assert_eq!(decode(&encode(&long).unwrap()).unwrap(), long);
    }

    #[test]
    fn bytes_that_are_not_a_registry_are_refused_with_a_reason() {
        let good = encode(&two()).unwrap();
        let changed = |at: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[at] = value;
            decode(&bytes).unwrap_err()
        };
        let role_at = 5 + 32;
        let name_at = role_at + 1 + 8 + 1;
        let mut longer = good.clone();
        longer.push(0);
        let mut many = vec![0x01];
        many.extend_from_slice(&(MAX_DEVICES as u32 + 1).to_be_bytes());

        assert_eq!(decode(&[]).unwrap_err(), "the bytes end too early");
        assert_eq!(
            decode(&[0x01, 0, 0]).unwrap_err(),
            "the bytes end too early"
        );
        assert_eq!(changed(0, 0x02), "the version is not known");
        assert_eq!(changed(role_at, 0x03), "a role is not known");
        assert_eq!(changed(role_at, 0x00), "a role is not known");
        assert_eq!(changed(name_at, 0x07), "a name of a device is not valid");
        assert_eq!(changed(name_at, 0xff), "a name of a device is not valid");
        assert_eq!(changed(4, 3), "the bytes end too early");
        assert_eq!(changed(4, 1), "bytes follow the last device");
        assert_eq!(decode(&longer).unwrap_err(), "bytes follow the last device");
        assert_eq!(
            decode(&many).unwrap_err(),
            "the file holds too many devices"
        );
        for cut in 5..good.len() {
            assert_eq!(decode(&good[..cut]).unwrap_err(), "the bytes end too early");
        }
    }

    #[test]
    fn the_largest_registry_fits_the_limit_of_the_file() {
        let full: Vec<_> = (0..MAX_DEVICES)
            .map(|_| device(1, &"n".repeat(64), DeviceRole::Full))
            .collect();

        assert_eq!(MAX_DEVICES, 4096);
        assert_eq!(encode(&full).unwrap().len() as u64, MAX_BYTES);
        assert_eq!(MAX_BYTES, 5 + 4096 * 106);
        assert_eq!(decode(&encode(&full).unwrap()).unwrap().len(), MAX_DEVICES);
    }
}
