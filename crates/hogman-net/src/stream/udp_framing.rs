use std::fmt;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};

use crate::{
    NetError, Result, UDP_FRAME_HEADER_LEN, UDP_FRAME_MAX_CHUNK, UDP_FRAME_MAX_FRAGMENTS,
    UDP_FRAME_MAX_PAYLOAD,
};

/// Fixed slot count of the O(1) bounded UDP reassembler ring.
pub const REASSEMBLER_MAX_SLOTS: usize = 64;

/// Hard memory cap across all in-flight reassembly slots (256 KiB).
pub const REASSEMBLER_MAX_BYTES: usize = 256 * 1024;

/// Expiry age for incomplete fragmented UDP messages (250 ms).
pub const REASSEMBLER_EXPIRY: Duration = Duration::from_millis(250);

/// Computes the per-fragment payload capacity given QUIC's `max_datagram_size` (`mds`):
/// `min(mds.saturating_sub(6), 1140)`.
#[inline]
pub fn fragment_chunk_cap(max_datagram_size: usize) -> usize {
    max_datagram_size
        .saturating_sub(UDP_FRAME_HEADER_LEN)
        .min(UDP_FRAME_MAX_CHUNK)
}

/// Stateful helper that assigns monotonic 32-bit `msg_id`s and fragments app-level
/// UDP datagrams into bounded 6-byte-headed QUIC datagrams.
#[derive(Debug, Default)]
pub struct UdpFragmenter {
    next_msg_id: u32,
}

impl UdpFragmenter {
    /// Creates a new fragmenter starting at `msg_id = 0`.
    pub fn new() -> Self {
        Self { next_msg_id: 0 }
    }

    /// Creates a new fragmenter with a custom starting `msg_id`.
    pub fn with_initial_id(next_msg_id: u32) -> Self {
        Self { next_msg_id }
    }

    /// Fragments `payload` for a connection with `max_datagram_size`.
    pub fn fragment(&mut self, payload: &[u8], max_datagram_size: usize) -> Result<Vec<Bytes>> {
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1);
        fragment_datagram(msg_id, payload, max_datagram_size)
    }
}

/// Fragments `payload` into `1..=16` datagrams with the 6-byte header
/// `[u32 msg_id (BE)][u8 idx][u8 total]`.
pub fn fragment_datagram(
    msg_id: u32,
    payload: &[u8],
    max_datagram_size: usize,
) -> Result<Vec<Bytes>> {
    let chunk_cap = fragment_chunk_cap(max_datagram_size);
    if chunk_cap == 0 {
        return Err(NetError::Framing(format!(
            "max_datagram_size {max_datagram_size} is too small for 6-byte header"
        )));
    }
    if payload.len() > UDP_FRAME_MAX_PAYLOAD {
        return Err(NetError::Framing(format!(
            "payload length {} exceeds max {} bytes",
            payload.len(),
            UDP_FRAME_MAX_PAYLOAD
        )));
    }

    if payload.is_empty() {
        let mut frame = BytesMut::with_capacity(UDP_FRAME_HEADER_LEN);
        frame.put_u32(msg_id);
        frame.put_u8(0);
        frame.put_u8(1);
        return Ok(vec![frame.freeze()]);
    }

    let total = payload.len().div_ceil(chunk_cap);
    if total > usize::from(UDP_FRAME_MAX_FRAGMENTS) {
        return Err(NetError::Framing(format!(
            "payload of {} bytes requires {total} fragments at chunk_cap {chunk_cap}, exceeding max {}",
            payload.len(),
            UDP_FRAME_MAX_FRAGMENTS
        )));
    }
    let total_u8 = total as u8;

    let mut out = Vec::with_capacity(total);
    for (idx, chunk) in payload.chunks(chunk_cap).enumerate() {
        let mut frame = BytesMut::with_capacity(UDP_FRAME_HEADER_LEN + chunk.len());
        frame.put_u32(msg_id);
        frame.put_u8(idx as u8);
        frame.put_u8(total_u8);
        frame.put_slice(chunk);
        out.push(frame.freeze());
    }
    Ok(out)
}

#[derive(Debug)]
struct AssemblySlot {
    msg_id: u32,
    total: u8,
    received_mask: u16,
    received_count: u8,
    created_at: Instant,
    buffered_bytes: usize,
    chunks: [Option<Bytes>; UDP_FRAME_MAX_FRAGMENTS as usize],
}

impl AssemblySlot {
    fn new(msg_id: u32, total: u8, idx: u8, payload: Bytes, now: Instant) -> Self {
        let len = payload.len();
        let mut chunks: [Option<Bytes>; UDP_FRAME_MAX_FRAGMENTS as usize] = Default::default();
        chunks[usize::from(idx)] = Some(payload);
        Self {
            msg_id,
            total,
            received_mask: 1u16 << idx,
            received_count: 1,
            created_at: now,
            buffered_bytes: len,
            chunks,
        }
    }

    fn assemble(mut self) -> Bytes {
        let mut out = BytesMut::with_capacity(self.buffered_bytes);
        for slot in self.chunks.iter_mut().take(usize::from(self.total)) {
            if let Some(chunk) = slot.take() {
                out.put_slice(&chunk);
            }
        }
        out.freeze()
    }
}

/// Bounded O(1) 64-slot / 256 KiB ring reassembler with 250 ms expiry.
///
/// Guarantees zero unbounded allocations: at most 64 partial messages and at most
/// 256 KiB of buffered fragment payload bytes exist at any instant.
pub struct UdpReassembler {
    slots: [Option<AssemblySlot>; REASSEMBLER_MAX_SLOTS],
    ring_cursor: usize,
    active_slots: usize,
    total_buffered_bytes: usize,
    expiry: Duration,
}

impl fmt::Debug for UdpReassembler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpReassembler")
            .field("active_slots", &self.active_slots)
            .field("total_buffered_bytes", &self.total_buffered_bytes)
            .field("expiry", &self.expiry)
            .finish()
    }
}

impl Default for UdpReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpReassembler {
    /// Creates a reassembler with the canonical 64-slot / 256 KiB / 250 ms limits.
    pub fn new() -> Self {
        Self::with_expiry(REASSEMBLER_EXPIRY)
    }

    /// Creates a reassembler with a custom expiry duration.
    pub fn with_expiry(expiry: Duration) -> Self {
        Self {
            slots: std::array::from_fn(|_| None),
            ring_cursor: 0,
            active_slots: 0,
            total_buffered_bytes: 0,
            expiry,
        }
    }

    /// Number of partially reassembled messages currently resident in the ring.
    pub fn active_slots(&self) -> usize {
        self.active_slots
    }

    /// Total payload bytes currently buffered across all in-flight slots (`<= 256 KiB`).
    pub fn buffered_bytes(&self) -> usize {
        self.total_buffered_bytes
    }

    /// Convenience wrapper around [`Self::push`] using `Instant::now()`.
    pub fn push_now(&mut self, frame: Bytes) -> Result<Option<Bytes>> {
        self.push(frame, Instant::now())
    }

    /// Reaps any incomplete messages older than `expiry` as of `now`.
    pub fn reap_expired(&mut self, now: Instant) {
        for slot_opt in &mut self.slots {
            if let Some(slot) = slot_opt
                && now.saturating_duration_since(slot.created_at) >= self.expiry
            {
                self.total_buffered_bytes = self
                    .total_buffered_bytes
                    .saturating_sub(slot.buffered_bytes);
                self.active_slots = self.active_slots.saturating_sub(1);
                *slot_opt = None;
            }
        }
    }

    /// Feeds one raw QUIC datagram frame into the reassembler.
    ///
    /// Returns:
    /// - `Ok(Some(payload))` when a full datagram has been assembled.
    /// - `Ok(None)` when the fragment was accepted into a partial slot.
    /// - `Err(NetError::Framing(_))` on malformed, out-of-bounds, oversized,
    ///   inconsistent, or duplicate fragments.
    pub fn push(&mut self, frame: Bytes, now: Instant) -> Result<Option<Bytes>> {
        if frame.len() < UDP_FRAME_HEADER_LEN {
            return Err(NetError::Framing(format!(
                "frame too short: {} bytes (minimum {})",
                frame.len(),
                UDP_FRAME_HEADER_LEN
            )));
        }

        let msg_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let idx = frame[4];
        let total = frame[5];

        if total == 0 || total > UDP_FRAME_MAX_FRAGMENTS {
            return Err(NetError::Framing(format!(
                "invalid fragment total {total} (must be 1..={UDP_FRAME_MAX_FRAGMENTS})"
            )));
        }
        if idx >= total {
            return Err(NetError::Framing(format!(
                "fragment idx {idx} out of bounds for total {total}"
            )));
        }

        let payload = frame.slice(UDP_FRAME_HEADER_LEN..);
        if payload.len() > UDP_FRAME_MAX_CHUNK {
            return Err(NetError::Framing(format!(
                "fragment payload {} exceeds max chunk {UDP_FRAME_MAX_CHUNK}",
                payload.len()
            )));
        }

        // Fast path: single-fragment datagrams bypass the ring completely.
        if total == 1 {
            return Ok(Some(payload));
        }

        self.reap_expired(now);

        // Lookup existing slot for msg_id (fixed 64-entry scan = O(1)).
        if let Some(pos) = self
            .slots
            .iter()
            .position(|s| matches!(s, Some(slot) if slot.msg_id == msg_id))
        {
            // Validate before mutating ring memory.
            {
                let slot = self.slots[pos].as_ref().expect("slot exists");
                if slot.total != total {
                    return Err(NetError::Framing(format!(
                        "inconsistent fragment total for msg {msg_id}: expected {}, got {total}",
                        slot.total
                    )));
                }
                if (slot.received_mask & (1u16 << idx)) != 0 {
                    return Err(NetError::Framing(format!(
                        "duplicate fragment idx {idx} for msg {msg_id}"
                    )));
                }
                if slot.buffered_bytes + payload.len() > UDP_FRAME_MAX_PAYLOAD {
                    return Err(NetError::Framing(format!(
                        "reassembled payload for msg {msg_id} exceeds max {UDP_FRAME_MAX_PAYLOAD} bytes"
                    )));
                }
            }

            // Enforce strict <= 256 KiB total cap by evicting oldest OTHER slots if needed.
            self.evict_for_budget(payload.len(), Some(pos))?;

            let completed = {
                let slot = self.slots[pos].as_mut().expect("slot exists");
                let add_len = payload.len();
                slot.chunks[usize::from(idx)] = Some(payload);
                slot.received_mask |= 1u16 << idx;
                slot.received_count += 1;
                slot.buffered_bytes += add_len;
                self.total_buffered_bytes += add_len;
                slot.received_count == slot.total
            };

            if completed {
                let slot = self.slots[pos].take().expect("slot exists");
                self.total_buffered_bytes = self
                    .total_buffered_bytes
                    .saturating_sub(slot.buffered_bytes);
                self.active_slots = self.active_slots.saturating_sub(1);
                return Ok(Some(slot.assemble()));
            }
            return Ok(None);
        }

        // New partial message: ensure byte budget first, then allocate or evict a ring slot.
        self.evict_for_budget(payload.len(), None)?;
        let target_pos = self.allocate_slot_index();
        let add_len = payload.len();
        self.slots[target_pos] = Some(AssemblySlot::new(msg_id, total, idx, payload, now));
        self.active_slots += 1;
        self.total_buffered_bytes += add_len;
        Ok(None)
    }

    fn evict_for_budget(&mut self, incoming_bytes: usize, protect_pos: Option<usize>) -> Result<()> {
        while self.total_buffered_bytes + incoming_bytes > REASSEMBLER_MAX_BYTES {
            let Some(victim) = self.find_oldest_slot(protect_pos) else {
                return Err(NetError::Framing(
                    "reassembler memory budget exhausted".to_string(),
                ));
            };
            self.evict_slot(victim);
        }
        Ok(())
    }

    fn find_oldest_slot(&self, protect_pos: Option<usize>) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != protect_pos)
            .filter_map(|(i, s)| s.as_ref().map(|slot| (i, slot.created_at)))
            .min_by_key(|(_, created)| *created)
            .map(|(i, _)| i)
    }

    fn allocate_slot_index(&mut self) -> usize {
        for offset in 0..REASSEMBLER_MAX_SLOTS {
            let idx = (self.ring_cursor + offset) % REASSEMBLER_MAX_SLOTS;
            if self.slots[idx].is_none() {
                self.ring_cursor = (idx + 1) % REASSEMBLER_MAX_SLOTS;
                return idx;
            }
        }
        // Ring is full (64 active slots): evict the oldest slot (or ring cursor).
        let victim = self.find_oldest_slot(None).unwrap_or(self.ring_cursor);
        self.evict_slot(victim);
        self.ring_cursor = (victim + 1) % REASSEMBLER_MAX_SLOTS;
        victim
    }

    fn evict_slot(&mut self, idx: usize) {
        if let Some(slot) = self.slots[idx].take() {
            self.total_buffered_bytes = self
                .total_buffered_bytes
                .saturating_sub(slot.buffered_bytes);
            self.active_slots = self.active_slots.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framer_1300b_roundtrip() {
        let mut frag = UdpFragmenter::new();
        let mut reasm = UdpReassembler::new();
        let payload = vec![0xAB; 1300];
        let frames = frag.fragment(&payload, 1200).expect("fragment 1300B");
        assert_eq!(frames.len(), 2);
        // Header check: chunk_cap = min(1200 - 6, 1140) = 1140
        assert_eq!(frames[0].len(), 6 + 1140);
        assert_eq!(frames[1].len(), 6 + 160);
        assert_eq!(frames[0][4], 0);
        assert_eq!(frames[0][5], 2);
        assert_eq!(frames[1][4], 1);
        assert_eq!(frames[1][5], 2);

        let now = Instant::now();
        // Out-of-order reassembly
        assert_eq!(reasm.push(frames[1].clone(), now).unwrap(), None);
        assert_eq!(reasm.active_slots(), 1);
        let out = reasm.push(frames[0].clone(), now).unwrap().unwrap();
        assert_eq!(out.as_ref(), payload.as_slice());
        assert_eq!(reasm.active_slots(), 0);
        assert_eq!(reasm.buffered_bytes(), 0);
    }

    #[test]
    fn framer_max_18kib_payload_and_over_16_rejected() {
        let mut frag = UdpFragmenter::new();
        let mut reasm = UdpReassembler::new();
        let max_payload: Vec<u8> = (0..UDP_FRAME_MAX_PAYLOAD)
            .map(|i| (i % 251) as u8)
            .collect();
        assert!(max_payload.len() <= 18 * 1024);

        let frames = frag.fragment(&max_payload, 1500).expect("fragment max");
        assert_eq!(frames.len(), 16);

        let now = Instant::now();
        for (i, frame) in frames.iter().enumerate() {
            let res = reasm.push(frame.clone(), now).unwrap();
            if i + 1 < frames.len() {
                assert!(res.is_none());
            } else {
                assert_eq!(res.unwrap().as_ref(), max_payload.as_slice());
            }
        }

        // > 16 fragments (1 byte over max payload) must be rejected.
        let too_big = vec![0u8; UDP_FRAME_MAX_PAYLOAD + 1];
        assert!(frag.fragment(&too_big, 1500).is_err());

        // Also reject when smaller mds forces > 16 fragments (e.g. chunk_cap=100, payload=1601).
        let too_many_frags = vec![0u8; 1601];
        assert!(frag.fragment(&too_many_frags, 106).is_err());
    }

    #[test]
    fn reassembler_250ms_expiry() {
        let mut reasm = UdpReassembler::new();
        let t0 = Instant::now();
        let frames = fragment_datagram(7, &[42u8; 1500], 1200).unwrap();
        assert_eq!(frames.len(), 2);

        assert_eq!(reasm.push(frames[0].clone(), t0).unwrap(), None);
        assert_eq!(reasm.active_slots(), 1);
        assert_eq!(reasm.buffered_bytes(), 1140);

        // After 250ms, the first fragment expires so pushing the second fragment
        // starts a fresh partial slot instead of completing the stale message.
        let t1 = t0 + Duration::from_millis(250);
        assert_eq!(reasm.push(frames[1].clone(), t1).unwrap(), None);
        assert_eq!(reasm.active_slots(), 1);
        assert_eq!(reasm.buffered_bytes(), 360);
    }

    #[test]
    fn reassembler_64_slot_and_256kib_cap() {
        let mut reasm = UdpReassembler::new();
        let t0 = Instant::now();

        // Push 100 distinct incomplete messages: active slots must stay <= 64.
        for msg_id in 0u32..100 {
            let frames = fragment_datagram(msg_id, &[1u8; 2000], 1200).unwrap();
            assert_eq!(
                reasm
                    .push(frames[0].clone(), t0 + Duration::from_micros(msg_id as u64))
                    .unwrap(),
                None
            );
            assert!(reasm.active_slots() <= REASSEMBLER_MAX_SLOTS);
            assert!(reasm.buffered_bytes() <= REASSEMBLER_MAX_BYTES);
        }
        assert_eq!(reasm.active_slots(), REASSEMBLER_MAX_SLOTS);

        // Now push heavy 15-fragment incomplete messages to verify 256 KiB byte cap.
        let mut reasm_bytes = UdpReassembler::new();
        for msg_id in 0u32..40 {
            let frames = fragment_datagram(msg_id, &[2u8; 16 * 1140], 1500).unwrap();
            for frame in frames.iter().take(15) {
                let res = reasm_bytes
                    .push(frame.clone(), t0 + Duration::from_micros(msg_id as u64))
                    .unwrap();
                assert!(res.is_none());
                assert!(reasm_bytes.buffered_bytes() <= REASSEMBLER_MAX_BYTES);
                assert!(reasm_bytes.active_slots() <= REASSEMBLER_MAX_SLOTS);
            }
        }
    }

    #[test]
    fn reassembler_rejects_corrupt_and_duplicate_fragments() {
        let mut reasm = UdpReassembler::new();
        let now = Instant::now();

        // Truncated header (< 6 bytes)
        assert!(reasm.push(Bytes::from_static(&[0, 1, 2, 3, 4]), now).is_err());

        // total == 0
        assert!(reasm.push(Bytes::from_static(&[0, 0, 0, 1, 0, 0]), now).is_err());

        // total > 16
        assert!(reasm.push(Bytes::from_static(&[0, 0, 0, 1, 0, 17]), now).is_err());

        // idx >= total
        assert!(reasm.push(Bytes::from_static(&[0, 0, 0, 1, 2, 2]), now).is_err());

        // Chunk > 1140 bytes
        let mut oversized = BytesMut::with_capacity(6 + 1141);
        oversized.put_u32(99);
        oversized.put_u8(0);
        oversized.put_u8(2);
        oversized.put_bytes(0x55, 1141);
        assert!(reasm.push(oversized.freeze(), now).is_err());

        // Duplicate idx
        let frames = fragment_datagram(55, &[7u8; 1500], 1200).unwrap();
        assert_eq!(reasm.push(frames[0].clone(), now).unwrap(), None);
        assert!(reasm.push(frames[0].clone(), now).is_err());

        // Inconsistent total for same msg_id
        let mut bad_total = BytesMut::with_capacity(16);
        bad_total.put_u32(55);
        bad_total.put_u8(1);
        bad_total.put_u8(3); // slot expects total=2
        bad_total.put_slice(b"abc");
        assert!(reasm.push(bad_total.freeze(), now).is_err());
    }
}
