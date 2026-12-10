use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

const PACKET_SLOTS: usize = 32;

pub(crate) struct PacketQueue {
    slots: Vec<Vec<u8>>,
    head: usize,
    len: usize,
    mtu: usize,
}

impl PacketQueue {
    pub(crate) fn new(mtu: usize) -> Self {
        Self {
            slots: (0..PACKET_SLOTS).map(|_| Vec::with_capacity(mtu)).collect(),
            head: 0,
            len: 0,
            mtu,
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        self.len == PACKET_SLOTS
    }

    pub(crate) fn front(&self) -> Option<&[u8]> {
        (self.len != 0).then(|| self.slots[self.head].as_slice())
    }

    pub(crate) fn pop(&mut self) {
        if self.len != 0 {
            self.head = (self.head + 1) % PACKET_SLOTS;
            self.len -= 1;
        }
    }
}

pub(crate) struct PacketDevice<'a> {
    pub(crate) input: Option<&'a [u8]>,
    pub(crate) output: &'a mut PacketQueue,
}

impl Device for PacketDevice<'_> {
    type RxToken<'a>
        = PacketRx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = PacketTx<'a>
    where
        Self: 'a;

    fn receive(&mut self, _now: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.output.is_full() {
            return None;
        }
        Some((PacketRx(self.input.take()?), PacketTx(self.output)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<Self::TxToken<'_>> {
        if self.output.is_full() {
            return None;
        }
        Some(PacketTx(self.output))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.output.mtu;
        caps
    }
}

pub(crate) struct PacketRx<'a>(&'a [u8]);

impl RxToken for PacketRx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

pub(crate) struct PacketTx<'a>(&'a mut PacketQueue);

impl TxToken for PacketTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let queue = self.0;
        let slot = &mut queue.slots[(queue.head + queue.len) % PACKET_SLOTS];
        slot.resize(len, 0);
        queue.len += 1;
        f(slot)
    }
}
